package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/notify"
	"github.com/watchtower-easm/watchtower/internal/secretbox"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/tools"
)

var providerRe = regexp.MustCompile(`^[a-z0-9]{2,40}$`)

// ---------- tools ----------

type toolWorkerStatus struct {
	WorkerID  string    `json:"worker_id"`
	Installed bool      `json:"installed"`
	Version   string    `json:"version"`
	Error     string    `json:"error"`
	CheckedAt time.Time `json:"checked_at"`
}

type toolDTO struct {
	tools.Descriptor
	ModuleName string             `json:"module_name"`
	Enabled    bool               `json:"enabled"`
	Config     tools.Config       `json:"config"`
	Health     string             `json:"health"` // ok | version_mismatch | missing | unknown
	HealthText string             `json:"health_text"`
	Workers    []toolWorkerStatus `json:"workers"`
	Stats      map[string]any     `json:"stats"`
	LastError  map[string]any     `json:"last_error"`
}

func (s *Server) ensureTools(ctx context.Context) error {
	for _, d := range tools.Registry() {
		if err := s.q.EnsureTool(ctx, db.EnsureToolParams{ID: d.ID, Enabled: true, Config: []byte("{}")}); err != nil {
			return err
		}
	}
	return nil
}

func moduleName(id string) string {
	for _, m := range tools.Modules {
		if m.ID == id {
			return m.Name
		}
	}
	return id
}

func (s *Server) handleListTools(w http.ResponseWriter, r *http.Request, _ *Principal) {
	ctx := r.Context()
	if err := s.ensureTools(ctx); err != nil {
		s.internalError(w, r, "ensure tools", err)
		return
	}
	rows, err1 := s.q.ListTools(ctx)
	status, err2 := s.q.ListToolStatus(ctx)
	stats, err3 := s.q.ToolStats(ctx)
	lastErrs, err4 := s.q.LastToolErrors(ctx)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		s.internalError(w, r, "list tools", err)
		return
	}
	global := map[string]db.Tool{}
	for _, t := range rows {
		global[t.ID] = t
	}
	out := make([]toolDTO, 0, len(tools.Registry()))
	for _, d := range tools.Registry() {
		dto := toolDTO{Descriptor: d, ModuleName: moduleName(d.Module), Enabled: global[d.ID].Enabled,
			Config: tools.ParseStored(d, global[d.ID].Config), Workers: []toolWorkerStatus{}, Health: "unknown",
			HealthText: "No worker is running, so the tool's presence could not be checked."}
		installed, mismatch := 0, false
		for _, st := range status {
			if st.ToolID != d.ID {
				continue
			}
			dto.Workers = append(dto.Workers, toolWorkerStatus{WorkerID: st.WorkerID, Installed: st.Installed, Version: st.Version, Error: st.Error, CheckedAt: st.CheckedAt})
			if st.Installed {
				installed++
				if st.Version != d.PinnedVersion && !d.AnyVersion {
					mismatch = true
				}
			}
		}
		switch {
		case len(dto.Workers) == 0:
		case installed == 0:
			dto.Health, dto.HealthText = "missing", "Not installed on any running worker."
		case installed < len(dto.Workers):
			dto.Health, dto.HealthText = "missing", "Missing on some workers."
		case mismatch:
			dto.Health, dto.HealthText = "version_mismatch", "Installed, but a worker runs a different version than the adapter was tested with ("+d.PinnedVersion+")."
		default:
			dto.Health, dto.HealthText = "ok", "Installed on every running worker."
		}
		for _, st := range stats {
			if st.ToolID == d.ID {
				dto.Stats = map[string]any{"runs": st.Runs, "succeeded": st.Succeeded, "failed": st.Failed, "findings": st.Findings,
					"avg_seconds": st.AvgSeconds, "last_run_at": nilIfEpoch(st.LastRunAt), "last_success_at": nilIfEpoch(st.LastSuccessAt)}
			}
		}
		for _, le := range lastErrs {
			if le.ToolID == d.ID {
				dto.LastError = map[string]any{"state": le.State, "error": le.Error, "stderr_tail": le.StderrTail, "at": le.FinishedAt}
			}
		}
		out = append(out, dto)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "modules": tools.Modules})
}

func nilIfEpoch(t time.Time) *time.Time {
	if t.Unix() <= 0 {
		return nil
	}
	return &t
}

func (s *Server) handleUpdateTool(w http.ResponseWriter, r *http.Request, p *Principal) {
	d, ok := tools.Lookup(r.PathValue("id"))
	if !ok {
		writeProblem(w, r, http.StatusNotFound, "No such tool.", nil)
		return
	}
	var in struct {
		Enabled *bool          `json:"enabled"`
		Config  map[string]any `json:"config"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	if err := s.ensureTools(ctx); err != nil {
		s.internalError(w, r, "ensure tools", err)
		return
	}
	cur, err := s.q.GetTool(ctx, d.ID)
	if err != nil {
		s.internalError(w, r, "load tool", err)
		return
	}
	enabled, cfgRaw := cur.Enabled, cur.Config
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	if in.Config != nil {
		if len(d.Options) == 0 {
			writeProblem(w, r, http.StatusUnprocessableEntity, "This tool has no settings of its own.", nil)
			return
		}
		cfg, errs := tools.Validate(d, in.Config)
		if errs != nil {
			writeProblem(w, r, http.StatusUnprocessableEntity, "Some settings need attention.", errs)
			return
		}
		cfgRaw, _ = json.Marshal(cfg)
	}
	updated, err := s.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: enabled, Config: cfgRaw, ID: d.ID})
	if err != nil {
		s.internalError(w, r, "update tool", err)
		return
	}
	s.audit(r, s.q, p, "tool.update", "tool", d.ID, "success", map[string]any{"enabled": updated.Enabled, "config": json.RawMessage(updated.Config)})
	writeJSON(w, http.StatusOK, map[string]any{"id": d.ID, "enabled": updated.Enabled, "config": tools.ParseStored(d, updated.Config)})
}

// ---------- API credentials ----------

func (s *Server) knownSources(ctx context.Context) ([]tools.SubfinderSource, error) {
	status, err := s.q.ListToolStatus(ctx)
	if err != nil {
		return nil, err
	}
	for _, st := range status {
		if st.ToolID != "subfinder" || !st.Installed {
			continue
		}
		var details struct {
			Sources []tools.SubfinderSource `json:"sources"`
		}
		if json.Unmarshal(st.Details, &details) == nil && len(details.Sources) > 0 {
			return details.Sources, nil
		}
	}
	return nil, nil
}

func (s *Server) handleListCredentials(w http.ResponseWriter, r *http.Request, _ *Principal) {
	ctx := r.Context()
	sources, err := s.knownSources(ctx)
	if err != nil {
		s.internalError(w, r, "load sources", err)
		return
	}
	creds, err := s.q.ListCredentials(ctx)
	if err != nil {
		s.internalError(w, r, "list credentials", err)
		return
	}
	type item struct {
		Provider       string     `json:"provider"`
		Tools          []string   `json:"tools"`
		KeyRequirement string     `json:"key_requirement"` // required | optional | unknown
		Configured     bool       `json:"configured"`
		KeyCount       int32      `json:"key_count"`
		Hint           string     `json:"hint"`
		UpdatedAt      *time.Time `json:"updated_at"`
	}
	byProvider := map[string]*item{}
	var order []string
	for _, src := range sources {
		if src.KeyRequirement == "none" || src.KeyRequirement == "" {
			continue
		}
		byProvider[src.Name] = &item{Provider: src.Name, Tools: []string{"subfinder"}, KeyRequirement: src.KeyRequirement}
		order = append(order, src.Name)
	}
	for _, c := range creds {
		it, ok := byProvider[c.Provider]
		if !ok {
			it = &item{Provider: c.Provider, Tools: []string{"subfinder"}, KeyRequirement: "unknown"}
			byProvider[c.Provider] = it
			order = append(order, c.Provider)
		}
		t := c.UpdatedAt
		it.Configured, it.KeyCount, it.Hint, it.UpdatedAt = true, c.KeyCount, c.Hint, &t
	}
	sort.Strings(order)
	out := make([]item, 0, len(order))
	for _, name := range order {
		out = append(out, *byProvider[name])
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "sources_known": len(sources) > 0, "encryption_ready": s.box != nil})
}

func validKey(k string) bool {
	if len(k) < 6 || len(k) > 500 {
		return false
	}
	for _, r := range k {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func (s *Server) handlePutCredential(w http.ResponseWriter, r *http.Request, p *Principal) {
	provider := r.PathValue("provider")
	if !providerRe.MatchString(provider) {
		writeProblem(w, r, http.StatusNotFound, "No such provider.", nil)
		return
	}
	var in struct {
		Keys []string `json:"keys"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	if s.box == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "Credential storage is not available: the server has no master key.", nil)
		return
	}
	sources, err := s.knownSources(ctx)
	if err != nil {
		s.internalError(w, r, "load sources", err)
		return
	}
	if len(sources) > 0 {
		known := false
		for _, src := range sources {
			if src.Name == provider && src.KeyRequirement != "none" {
				known = true
			}
		}
		if !known {
			writeProblem(w, r, http.StatusNotFound, "The installed Subfinder version has no source with that name that takes an API key.", nil)
			return
		}
	}
	var keys []string
	for _, k := range in.Keys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if !validKey(k) {
			writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{
				"keys": "Each key must be 6 to 500 characters without spaces or line breaks. For providers that need an ID and a secret, enter them as id:secret."})
			return
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 || len(keys) > 10 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{"keys": "Enter between 1 and 10 keys, one per line."})
		return
	}
	plain, _ := json.Marshal(keys)
	sealed, err := s.box.Seal(plain, "credential:"+provider)
	if err != nil {
		s.internalError(w, r, "encrypt credential", err)
		return
	}
	if err := s.q.UpsertCredential(ctx, db.UpsertCredentialParams{ID: uuid.Must(uuid.NewV7()), Provider: provider, Secret: sealed,
		KeyCount: int32(len(keys)), Hint: secretbox.Hint(keys[0]), UpdatedBy: &p.User.ID}); err != nil {
		s.internalError(w, r, "store credential", err)
		return
	}
	s.audit(r, s.q, p, "credential.set", "credential", provider, "success", map[string]any{"key_count": len(keys)})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteCredential(w http.ResponseWriter, r *http.Request, p *Principal) {
	provider := r.PathValue("provider")
	if !providerRe.MatchString(provider) {
		writeProblem(w, r, http.StatusNotFound, "No such provider.", nil)
		return
	}
	n, err := s.q.DeleteCredential(r.Context(), provider)
	if err != nil {
		s.internalError(w, r, "delete credential", err)
		return
	}
	if n == 0 {
		writeProblem(w, r, http.StatusNotFound, "No key is stored for this provider.", nil)
		return
	}
	s.audit(r, s.q, p, "credential.delete", "credential", provider, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// ---------- notification channels ----------

type channelDTO struct {
	ID              uuid.UUID      `json:"id"`
	ProjectID       *uuid.UUID     `json:"project_id"`
	ProjectName     string         `json:"project_name"`
	Kind            string         `json:"kind"`
	Name            string         `json:"name"`
	Enabled         bool           `json:"enabled"`
	Config          map[string]any `json:"config"`
	SecretHint      string         `json:"secret_hint"`
	EventTypes      []string       `json:"event_types"`
	MinSeverity     string         `json:"min_severity"`
	VulnMinSeverity string         `json:"vuln_min_severity"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
	// Telegram is set for Telegram channels: the bot's name and who has started it.
	Telegram *channelTelegramDTO `json:"telegram"`
}

type channelInput struct {
	ProjectID   *uuid.UUID     `json:"project_id"`
	Kind        string         `json:"kind"`
	Name        string         `json:"name"`
	Enabled     *bool          `json:"enabled"`
	Config      map[string]any `json:"config"`
	Secret      string         `json:"secret"`
	EventTypes  []string       `json:"event_types"`
	MinSeverity string         `json:"min_severity"`
	// VulnMinSeverity: report vulnerabilities from this severity; "off" = never. Empty keeps the
	// current value (or the default, medium, for a new channel).
	VulnMinSeverity string `json:"vuln_min_severity"`
}

func (s *Server) validateChannel(ctx context.Context, in *channelInput, secretRequired bool) map[string]string {
	errs := map[string]string{}
	in.Name = strings.TrimSpace(in.Name)
	if !validDisplayName(in.Name) || len(in.Name) > 80 {
		errs["name"] = "Enter a name of 1 to 80 characters."
	}
	if in.MinSeverity == "" {
		in.MinSeverity = "low"
	}
	if !notify.ValidSeverity(in.MinSeverity) {
		errs["min_severity"] = "Choose a severity."
	}
	if in.VulnMinSeverity == "" {
		in.VulnMinSeverity = "medium"
	}
	if !notify.ValidVulnSeverity(in.VulnMinSeverity) {
		errs["vuln_min_severity"] = "Choose a severity, or off."
	}
	types, ok := notify.SortedTypes(in.EventTypes)
	if !ok {
		errs["event_types"] = "Unknown event type."
	}
	in.EventTypes = types
	clean := map[string]any{}
	if in.Kind == "telegram" {
		chat, _ := in.Config["chat_id"].(string)
		clean["chat_id"] = strings.TrimSpace(chat)
		// subscribers: also send to everyone who starts the bot. auto_approve: without an operator's
		// approval in Watchtower. Only literal true switches either on.
		if on, _ := in.Config["subscribers"].(bool); on {
			clean["subscribers"] = true
			if auto, _ := in.Config["auto_approve"].(bool); auto {
				clean["auto_approve"] = true
			}
		}
		// asset_cards: each new subdomain as its own message with a Details button. On unless the
		// request switches it off with a literal false.
		if on, set := in.Config["asset_cards"].(bool); set && !on {
			clean["asset_cards"] = false
		}
	}
	in.Config = clean
	in.Secret = strings.TrimSpace(in.Secret)
	if secretRequired || in.Secret != "" {
		for k, v := range notify.ValidateDestination(in.Kind, in.Secret, in.Config, s.cfg.Notify.AllowHTTP) {
			errs[k] = v
		}
	} else if in.Kind == "telegram" {
		if e := notify.ValidateDestination(in.Kind, "0000000:placeholderplaceholderplaceholder", in.Config, false)["chat_id"]; e != "" {
			errs["chat_id"] = e
		}
	}
	if in.ProjectID != nil {
		if _, err := s.q.GetProject(ctx, *in.ProjectID); err != nil {
			errs["project_id"] = "Choose an existing project."
		}
	}
	return errs
}

func channelHint(kind, secret string) string {
	if kind == "telegram" {
		if i := strings.IndexByte(secret, ':'); i > 0 {
			return "bot " + secret[:i] + " ••••"
		}
		return "••••"
	}
	// For webhooks show only the host: the path is the secret.
	rest := secret
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	return rest + "/••••"
}

func toChannelDTO(c db.NotificationChannel, projectName string) channelDTO {
	cfg := map[string]any{}
	_ = json.Unmarshal(c.Config, &cfg)
	types := c.EventTypes
	if types == nil {
		types = []string{}
	}
	dto := channelDTO{ID: c.ID, ProjectID: c.ProjectID, ProjectName: projectName, Kind: c.Kind, Name: c.Name, Enabled: c.Enabled, Config: cfg,
		SecretHint: c.Hint, EventTypes: types, MinSeverity: c.MinSeverity, VulnMinSeverity: c.VulnMinSeverity, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt}
	if c.Kind == "telegram" {
		dto.Telegram = &channelTelegramDTO{BotUsername: c.TgBotUsername, PolledAt: c.TgPolledAt, PollError: c.TgPollError}
	}
	return dto
}

func (s *Server) handleListChannels(w http.ResponseWriter, r *http.Request, _ *Principal) {
	rows, err := s.q.ListChannels(r.Context())
	if err != nil {
		s.internalError(w, r, "list channels", err)
		return
	}
	counts, err := s.q.TelegramSubscriberCounts(r.Context())
	if err != nil {
		s.internalError(w, r, "count subscribers", err)
		return
	}
	out := make([]channelDTO, 0, len(rows))
	for _, c := range rows {
		dto := toChannelDTO(db.NotificationChannel{ID: c.ID, ProjectID: c.ProjectID, Kind: c.Kind, Name: c.Name, Enabled: c.Enabled,
			Config: c.Config, Hint: c.Hint, EventTypes: c.EventTypes, MinSeverity: c.MinSeverity, VulnMinSeverity: c.VulnMinSeverity, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
			TgBotUsername: c.TgBotUsername, TgPolledAt: c.TgPolledAt, TgPollError: c.TgPollError}, c.ProjectName)
		if dto.Telegram != nil {
			for _, n := range counts {
				if n.ChannelID == c.ID {
					dto.Telegram.Active, dto.Telegram.Pending = n.Active, n.Pending
				}
			}
		}
		out = append(out, dto)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "event_types": notify.EventTypes, "default_event_types": notify.DefaultEventTypes,
		"severities": notify.Severities, "vuln_severities": notify.VulnSeverities, "encryption_ready": s.box != nil})
}

func (s *Server) handleCreateChannel(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in channelInput
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	if errs := s.validateChannel(ctx, &in, true); len(errs) > 0 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", errs)
		return
	}
	if s.box == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "Notification secrets cannot be stored: the server has no master key.", nil)
		return
	}
	id := uuid.Must(uuid.NewV7())
	if in.Kind == "telegram" {
		if taken, err := s.telegramBotTaken(ctx, in.Config, channelHint(in.Kind, in.Secret), db.NotificationChannel{ID: id}); err != nil {
			s.internalError(w, r, "check bot", err)
			return
		} else if taken {
			writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{"secret": botTakenMessage})
			return
		}
	}
	sealed, err := s.box.Seal([]byte(in.Secret), "channel:"+id.String())
	if err != nil {
		s.internalError(w, r, "encrypt secret", err)
		return
	}
	cfg, _ := json.Marshal(in.Config)
	enabled := in.Enabled == nil || *in.Enabled
	c, err := s.q.CreateChannel(ctx, db.CreateChannelParams{ID: id, ProjectID: in.ProjectID, Kind: in.Kind, Name: in.Name, Enabled: enabled, Config: cfg,
		Secret: sealed, Hint: channelHint(in.Kind, in.Secret), EventTypes: in.EventTypes, MinSeverity: in.MinSeverity, VulnMinSeverity: in.VulnMinSeverity, CreatedBy: &p.User.ID})
	if err != nil {
		s.internalError(w, r, "create channel", err)
		return
	}
	s.audit(r, s.q, p, "notification_channel.create", "notification_channel", c.ID.String(), "success", map[string]any{"kind": c.Kind, "name": c.Name})
	writeJSON(w, http.StatusCreated, toChannelDTO(c, ""))
}

func (s *Server) loadChannel(w http.ResponseWriter, r *http.Request) (db.NotificationChannel, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such notification channel.", nil)
		return db.NotificationChannel{}, false
	}
	c, err := s.q.GetChannel(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such notification channel.", nil)
		return db.NotificationChannel{}, false
	}
	if err != nil {
		s.internalError(w, r, "load channel", err)
		return db.NotificationChannel{}, false
	}
	return c, true
}

func (s *Server) handleUpdateChannel(w http.ResponseWriter, r *http.Request, p *Principal) {
	cur, ok := s.loadChannel(w, r)
	if !ok {
		return
	}
	var in channelInput
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	in.Kind = cur.Kind // the kind of an existing channel cannot change
	if in.VulnMinSeverity == "" {
		in.VulnMinSeverity = cur.VulnMinSeverity
	}
	if errs := s.validateChannel(ctx, &in, false); len(errs) > 0 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", errs)
		return
	}
	if cur.Kind == "telegram" {
		botHint := cur.Hint
		if in.Secret != "" {
			botHint = channelHint(cur.Kind, in.Secret)
		}
		if taken, err := s.telegramBotTaken(ctx, in.Config, botHint, cur); err != nil {
			s.internalError(w, r, "check bot", err)
			return
		} else if taken {
			writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{"secret": botTakenMessage})
			return
		}
	}
	cfg, _ := json.Marshal(in.Config)
	enabled := cur.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.internalError(w, r, "begin", err)
		return
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	q := s.q.WithTx(tx)
	c, err := q.UpdateChannel(ctx, db.UpdateChannelParams{ProjectID: in.ProjectID, Name: in.Name, Enabled: enabled, Config: cfg,
		EventTypes: in.EventTypes, MinSeverity: in.MinSeverity, VulnMinSeverity: in.VulnMinSeverity, ID: cur.ID})
	if err != nil {
		s.internalError(w, r, "update channel", err)
		return
	}
	if in.Secret != "" {
		if s.box == nil {
			writeProblem(w, r, http.StatusServiceUnavailable, "Notification secrets cannot be stored: the server has no master key.", nil)
			return
		}
		sealed, err := s.box.Seal([]byte(in.Secret), "channel:"+cur.ID.String())
		if err != nil {
			s.internalError(w, r, "encrypt secret", err)
			return
		}
		hint := channelHint(cur.Kind, in.Secret)
		if err := q.UpdateChannelSecret(ctx, db.UpdateChannelSecretParams{Secret: sealed, Hint: hint, ID: cur.ID}); err != nil {
			s.internalError(w, r, "update secret", err)
			return
		}
		c.Hint = hint
		if cur.Kind == "telegram" {
			// A new token may belong to another bot, whose updates start from the beginning.
			if err := q.ResetTelegramPoll(ctx, cur.ID); err != nil {
				s.internalError(w, r, "reset bot state", err)
				return
			}
			c.TgBotUsername, c.TgPollError = "", ""
		}
	}
	s.audit(r, q, p, "notification_channel.update", "notification_channel", cur.ID.String(), "success",
		map[string]any{"name": c.Name, "enabled": c.Enabled, "secret_changed": in.Secret != ""})
	if err := tx.Commit(ctx); err != nil {
		s.internalError(w, r, "commit", err)
		return
	}
	writeJSON(w, http.StatusOK, toChannelDTO(c, ""))
}

func (s *Server) handleDeleteChannel(w http.ResponseWriter, r *http.Request, p *Principal) {
	cur, ok := s.loadChannel(w, r)
	if !ok {
		return
	}
	if _, err := s.q.DeleteChannel(r.Context(), cur.ID); err != nil {
		s.internalError(w, r, "delete channel", err)
		return
	}
	s.audit(r, s.q, p, "notification_channel.delete", "notification_channel", cur.ID.String(), "success", map[string]any{"name": cur.Name})
	w.WriteHeader(http.StatusNoContent)
}

// handleTestChannel queues a test message. It is sent by a worker (the API makes no outbound
// requests); the client polls the returned delivery for the result.
func (s *Server) handleTestChannel(w http.ResponseWriter, r *http.Request, p *Principal) {
	cur, ok := s.loadChannel(w, r)
	if !ok {
		return
	}
	d, err := s.q.InsertTestDelivery(r.Context(), db.InsertTestDeliveryParams{ID: uuid.Must(uuid.NewV7()), ChannelID: cur.ID,
		Body: notify.TestMessage(cur.Name, time.Now().UTC())})
	if err != nil {
		s.internalError(w, r, "queue test", err)
		return
	}
	s.audit(r, s.q, p, "notification_channel.test", "notification_channel", cur.ID.String(), "success", nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"delivery_id": d.ID})
}

type deliveryDTO struct {
	ID            uuid.UUID  `json:"id"`
	ChannelID     uuid.UUID  `json:"channel_id"`
	ChannelName   string     `json:"channel_name"`
	ChannelKind   string     `json:"channel_kind"`
	ProjectName   string     `json:"project_name"`
	ScanID        *uuid.UUID `json:"scan_id"`
	Kind          string     `json:"kind"`
	State         string     `json:"state"`
	EventCount    int32      `json:"event_count"`
	Body          string     `json:"body"`
	Attempt       int32      `json:"attempt"`
	MaxAttempts   int32      `json:"max_attempts"`
	NextAttemptAt time.Time  `json:"next_attempt_at"`
	LastError     string     `json:"last_error"`
	ResponseCode  *int32     `json:"response_code"`
	CreatedAt     time.Time  `json:"created_at"`
	DeliveredAt   *time.Time `json:"delivered_at"`
	// Telegram deliveries: how many chats received the message and how many did not. Recipients (who
	// they were) is filled when a single delivery is read.
	RecipientsDelivered int32          `json:"recipients_delivered"`
	RecipientsFailed    int32          `json:"recipients_failed"`
	Recipients          []recipientDTO `json:"recipients,omitempty"`
}

func (s *Server) handleListDeliveries(w http.ResponseWriter, r *http.Request, _ *Principal) {
	before, ok1 := queryUUID(r, "before")
	limit, ok2 := queryLimit(r, 50, 200)
	if !ok1 || !ok2 {
		badQuery(w, r)
		return
	}
	rows, err := s.q.ListDeliveries(r.Context(), db.ListDeliveriesParams{Before: before, RowLimit: int32(limit + 1)})
	if err != nil {
		s.internalError(w, r, "list deliveries", err)
		return
	}
	var next *uuid.UUID
	if len(rows) > limit {
		rows = rows[:limit]
		next = &rows[limit-1].ID
	}
	out := make([]deliveryDTO, 0, len(rows))
	for _, d := range rows {
		out = append(out, deliveryDTO{ID: d.ID, ChannelID: d.ChannelID, ChannelName: d.ChannelName, ChannelKind: d.ChannelKind, ProjectName: d.ProjectName,
			ScanID: d.ScanID, Kind: d.Kind, State: d.State, EventCount: d.EventCount, Body: d.Body, Attempt: d.Attempt, MaxAttempts: d.MaxAttempts,
			NextAttemptAt: d.NextAttemptAt, LastError: d.LastError, ResponseCode: d.ResponseCode, CreatedAt: d.CreatedAt, DeliveredAt: d.DeliveredAt})
	}
	ids := make([]uuid.UUID, 0, len(out))
	for _, d := range out {
		ids = append(ids, d.ID)
	}
	counts, err := s.q.DeliveryRecipientCounts(r.Context(), ids)
	if err != nil {
		s.internalError(w, r, "count recipients", err)
		return
	}
	for _, n := range counts {
		for i := range out {
			if out[i].ID == n.DeliveryID {
				out[i].RecipientsDelivered, out[i].RecipientsFailed = n.Delivered, n.Failed
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "next_cursor": next})
}

func (s *Server) handleGetDelivery(w http.ResponseWriter, r *http.Request, _ *Principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such delivery.", nil)
		return
	}
	d, err := s.q.GetDelivery(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such delivery.", nil)
		return
	}
	if err != nil {
		s.internalError(w, r, "load delivery", err)
		return
	}
	dto := deliveryDTO{ID: d.ID, ChannelID: d.ChannelID, ScanID: d.ScanID, Kind: d.Kind, State: d.State, EventCount: d.EventCount,
		Body: d.Body, Attempt: d.Attempt, MaxAttempts: d.MaxAttempts, NextAttemptAt: d.NextAttemptAt, LastError: d.LastError,
		ResponseCode: d.ResponseCode, CreatedAt: d.CreatedAt, DeliveredAt: d.DeliveredAt}
	if dto.Recipients, err = s.deliveryRecipients(r.Context(), d); err != nil {
		s.internalError(w, r, "load recipients", err)
		return
	}
	for _, rc := range dto.Recipients {
		if rc.State == "DELIVERED" {
			dto.RecipientsDelivered++
		} else {
			dto.RecipientsFailed++
		}
	}
	writeJSON(w, http.StatusOK, dto)
}

// ---------- workers and metadata ----------

func (s *Server) handleListWorkers(w http.ResponseWriter, r *http.Request, _ *Principal) {
	ctx := r.Context()
	workers, err := s.q.ListWorkers(ctx)
	if err != nil {
		s.internalError(w, r, "list workers", err)
		return
	}
	status, err := s.q.ListToolStatus(ctx)
	if err != nil {
		s.internalError(w, r, "list tool status", err)
		return
	}
	type workerDTO struct {
		ID              string             `json:"id"`
		Version         string             `json:"version"`
		StartedAt       time.Time          `json:"started_at"`
		LastHeartbeatAt time.Time          `json:"last_heartbeat_at"`
		Alive           bool               `json:"alive"`
		SlotsTotal      int32              `json:"slots_total"`
		SlotsUsed       int32              `json:"slots_used"`
		CPUs            float64            `json:"cpus"`
		MemoryBytes     int64              `json:"memory_bytes"`
		Tools           []toolWorkerStatus `json:"tools"`
	}
	out := make([]workerDTO, 0, len(workers))
	for _, wk := range workers {
		d := workerDTO{ID: wk.ID, Version: wk.Version, StartedAt: wk.StartedAt, LastHeartbeatAt: wk.LastHeartbeatAt,
			Alive: time.Since(wk.LastHeartbeatAt) < 60*time.Second, SlotsTotal: wk.SlotsTotal, SlotsUsed: wk.SlotsUsed, CPUs: wk.Cpus,
			MemoryBytes: wk.MemoryBytes, Tools: []toolWorkerStatus{}}
		for _, st := range status {
			if st.WorkerID == wk.ID {
				d.Tools = append(d.Tools, toolWorkerStatus{WorkerID: st.ToolID, Installed: st.Installed, Version: st.Version, Error: st.Error, CheckedAt: st.CheckedAt})
			}
		}
		out = append(out, d)
	}
	counts, err := s.q.ScanStateCounts(ctx)
	if err != nil {
		s.internalError(w, r, "scan counts", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "queue": map[string]any{"queued": counts.Queued, "running": counts.Running},
		"cluster_max_running_scans": s.workerLimits(ctx).ClusterMaxRunningScans, "server_time": time.Now().UTC()})
}

// handleMeta returns static reference data for forms.
func (s *Server) handleMeta(w http.ResponseWriter, _ *http.Request, _ *Principal) {
	type toolBrief struct {
		ID             string `json:"id"`
		Name           string `json:"name"`
		Module         string `json:"module"`
		Description    string `json:"description"`
		Intrusiveness  int    `json:"intrusiveness"`
		DefaultEnabled bool   `json:"default_enabled"`
		// Targets: "names" (needs a domain), "addresses" (IP and range targets only) or "" (both).
		Targets string `json:"targets"`
	}
	var tb []toolBrief
	for _, d := range tools.Registry() {
		tb = append(tb, toolBrief{d.ID, d.Name, d.Module, d.Description, d.Intrusiveness, d.DefaultEnabled, d.Targets})
	}
	writeJSON(w, http.StatusOK, map[string]any{"modules": tools.Modules, "tools": tb, "event_types": notify.EventTypes,
		"default_event_types": notify.DefaultEventTypes, "severities": notify.Severities,
		"limits": map[string]any{"min_scan_interval_seconds": minScanInterval, "max_scan_interval_seconds": maxScanInterval, "max_targets": maxTargets}})
}
