package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/ai"
	"github.com/watchtower-easm/watchtower/internal/secretbox"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// AI providers: an administrator stores how to reach each supported provider. Keys are encrypted
// and never returned. The API server has no internet access, so a connection check is queued here
// and run by a worker; the page polls for its result.

type aiCheckDTO struct {
	State       string     `json:"state"` // NONE | PENDING | RUNNING | OK | FAILED
	Detail      string     `json:"detail"`
	RequestedAt *time.Time `json:"requested_at"`
	CheckedAt   *time.Time `json:"checked_at"`
	Models      []string   `json:"models"`
}

type aiProviderDTO struct {
	ai.Descriptor
	Enabled   bool       `json:"enabled"`
	IsDefault bool       `json:"is_default"`
	BaseURL   string     `json:"base_url"`
	Model     string     `json:"model"`
	KeySet    bool       `json:"key_set"`
	KeyHint   string     `json:"key_hint"`
	Check     aiCheckDTO `json:"check"`
	UpdatedAt *time.Time `json:"updated_at"`
}

func toAIProviderDTO(d ai.Descriptor, row db.AiProvider) aiProviderDTO {
	models := []string{}
	_ = json.Unmarshal(row.Models, &models)
	out := aiProviderDTO{Descriptor: d, Enabled: row.Enabled, IsDefault: row.IsDefault, BaseURL: d.BaseURL(row.BaseUrl),
		Model: row.Model, KeySet: row.Secret != nil, KeyHint: row.Hint,
		Check: aiCheckDTO{State: row.CheckState, Detail: row.CheckDetail, RequestedAt: row.CheckRequestedAt, CheckedAt: row.CheckedAt, Models: models}}
	if row.UpdatedBy != nil {
		t := row.UpdatedAt
		out.UpdatedAt = &t
	}
	return out
}

func (s *Server) handleListAIProviders(w http.ResponseWriter, r *http.Request, _ *Principal) {
	rows, err := s.q.ListAIProviders(r.Context())
	if err != nil {
		s.internalError(w, r, "list ai providers", err)
		return
	}
	byID := map[string]db.AiProvider{}
	for _, row := range rows {
		byID[row.Provider] = row
	}
	items := make([]aiProviderDTO, 0, len(rows))
	for _, d := range ai.Providers() {
		if row, ok := byID[d.ID]; ok {
			items = append(items, toAIProviderDTO(d, row))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "encryption_ready": s.box != nil})
}

// aiProvider resolves the {provider} path value; false means the response was written.
func (s *Server) aiProvider(w http.ResponseWriter, r *http.Request, ctx context.Context) (ai.Descriptor, db.AiProvider, bool) {
	d, ok := ai.Lookup(r.PathValue("provider"))
	if !ok {
		writeProblem(w, r, http.StatusNotFound, "No such AI provider.", nil)
		return d, db.AiProvider{}, false
	}
	row, err := s.q.GetAIProvider(ctx, d.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such AI provider.", nil)
		return d, row, false
	}
	if err != nil {
		s.internalError(w, r, "load ai provider", err)
		return d, row, false
	}
	return d, row, true
}

func validAIKey(k string) bool {
	if len(k) < 8 || len(k) > 500 {
		return false
	}
	for _, c := range k {
		if c <= ' ' || c == 0x7f {
			return false
		}
	}
	return true
}

// handlePutAIProvider stores a provider's settings. api_key: omitted or empty keeps the stored key.
func (s *Server) handlePutAIProvider(w http.ResponseWriter, r *http.Request, p *Principal) {
	ctx := r.Context()
	d, row, ok := s.aiProvider(w, r, ctx)
	if !ok {
		return
	}
	var in struct {
		Enabled   bool    `json:"enabled"`
		IsDefault bool    `json:"is_default"`
		BaseURL   string  `json:"base_url"`
		Model     string  `json:"model"`
		APIKey    *string `json:"api_key"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	errs := map[string]string{}
	key := ""
	if in.APIKey != nil {
		key = strings.TrimSpace(*in.APIKey)
	}
	if key != "" && !validAIKey(key) {
		errs["api_key"] = "The key must be 8 to 500 characters, without spaces or line breaks."
	}
	baseURL := ""
	if d.BaseURLEditable {
		if strings.TrimSpace(in.BaseURL) != "" || in.Enabled {
			u, err := ai.ValidateBaseURL(in.BaseURL)
			if err != nil {
				errs["base_url"] = err.Error()
			}
			baseURL = u
		}
	}
	model := strings.TrimSpace(in.Model)
	switch {
	case model != "" && !ai.ValidModel(model):
		errs["model"] = "A model name has letters, digits and . _ : / @ + ~ [ ] - only, up to 200 characters."
	case model == "" && in.Enabled:
		errs["model"] = "Choose the model to use. A connection test lists the ones available."
	}
	if in.Enabled && d.NeedsKey && key == "" && row.Secret == nil {
		errs["api_key"] = "Enter the API key; this provider does not work without one."
	}
	if in.IsDefault && !in.Enabled {
		errs["is_default"] = "Only an enabled provider can be the default."
	}
	if len(errs) > 0 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", errs)
		return
	}
	if key != "" && s.box == nil {
		writeProblem(w, r, http.StatusServiceUnavailable, "Keys cannot be stored: the server has no master key.", nil)
		return
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.internalError(w, r, "begin", err)
		return
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	q := s.q.WithTx(tx)
	reset := key != "" || baseURL != row.BaseUrl
	if err := q.UpdateAIProvider(ctx, db.UpdateAIProviderParams{Enabled: in.Enabled, BaseUrl: baseURL, Model: model,
		ResetCheck: reset, UpdatedBy: &p.User.ID, Provider: d.ID}); err != nil {
		s.internalError(w, r, "store ai provider", err)
		return
	}
	if key != "" {
		sealed, err := s.box.Seal([]byte(key), "ai:"+d.ID)
		if err != nil {
			s.internalError(w, r, "encrypt ai key", err)
			return
		}
		if err := q.SetAIProviderSecret(ctx, db.SetAIProviderSecretParams{Secret: sealed, Hint: secretbox.Hint(key), Provider: d.ID}); err != nil {
			s.internalError(w, r, "store ai key", err)
			return
		}
	}
	// One default at most: clear the others first so the unique index never sees two.
	if in.IsDefault {
		if err := q.ClearAIDefault(ctx, d.ID); err != nil {
			s.internalError(w, r, "clear ai default", err)
			return
		}
	}
	if err := q.SetAIDefault(ctx, db.SetAIDefaultParams{IsDefault: in.IsDefault, Provider: d.ID}); err != nil {
		s.internalError(w, r, "set ai default", err)
		return
	}
	s.audit(r, q, p, "ai.provider.update", "ai_provider", d.ID, "success", map[string]any{"enabled": in.Enabled,
		"is_default": in.IsDefault, "model": model, "base_url": baseURL, "key_changed": key != ""})
	updated, err := q.GetAIProvider(ctx, d.ID)
	if err != nil {
		s.internalError(w, r, "reload ai provider", err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		s.internalError(w, r, "commit", err)
		return
	}
	writeJSON(w, http.StatusOK, toAIProviderDTO(d, updated))
}

// handleDeleteAIProvider forgets everything stored for a provider.
func (s *Server) handleDeleteAIProvider(w http.ResponseWriter, r *http.Request, p *Principal) {
	ctx := r.Context()
	d, _, ok := s.aiProvider(w, r, ctx)
	if !ok {
		return
	}
	n, err := s.q.ResetAIProvider(ctx, db.ResetAIProviderParams{UpdatedBy: &p.User.ID, Provider: d.ID})
	if err != nil {
		s.internalError(w, r, "reset ai provider", err)
		return
	}
	if n == 0 {
		writeProblem(w, r, http.StatusNotFound, "Nothing is stored for this provider.", nil)
		return
	}
	s.audit(r, s.q, p, "ai.provider.delete", "ai_provider", d.ID, "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

// handleTestAIProvider queues a connection check of the stored settings for a worker to run.
func (s *Server) handleTestAIProvider(w http.ResponseWriter, r *http.Request, p *Principal) {
	ctx := r.Context()
	d, row, ok := s.aiProvider(w, r, ctx)
	if !ok {
		return
	}
	switch {
	case d.NeedsKey && row.Secret == nil:
		writeProblem(w, r, http.StatusUnprocessableEntity, "Store an API key first.", nil)
		return
	case d.BaseURLEditable && row.BaseUrl == "":
		writeProblem(w, r, http.StatusUnprocessableEntity, "Store the address first.", nil)
		return
	}
	if _, err := s.q.RequestAICheck(ctx, d.ID); err != nil {
		s.internalError(w, r, "queue ai check", err)
		return
	}
	s.audit(r, s.q, p, "ai.provider.test", "ai_provider", d.ID, "success", nil)
	updated, err := s.q.GetAIProvider(ctx, d.ID)
	if err != nil {
		s.internalError(w, r, "reload ai provider", err)
		return
	}
	writeJSON(w, http.StatusAccepted, toAIProviderDTO(d, updated))
}
