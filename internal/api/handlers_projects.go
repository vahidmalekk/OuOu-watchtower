package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/scope"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/tools"
)

const (
	maxTargets          = 500
	minScanInterval     = 300
	maxScanInterval     = 30 * 24 * 3600
	defaultInactiveMiss = 3
)

var (
	tagRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,29}$`)
	slugRe = regexp.MustCompile(`[^a-z0-9]+`)
)

type targetDTO struct {
	Type              string `json:"type"`
	Value             string `json:"value"`
	IncludeSubdomains bool   `json:"include_subdomains"`
}

type projectDTO struct {
	ID                  uuid.UUID       `json:"id"`
	Name                string          `json:"name"`
	Slug                string          `json:"slug"`
	Description         string          `json:"description"`
	Tags                []string        `json:"tags"`
	Timezone            string          `json:"timezone"`
	Status              string          `json:"status"`
	MaxIntrusiveness    int32           `json:"max_intrusiveness"`
	ScanIntervalSeconds *int32          `json:"scan_interval_seconds"`
	NextScanAt          *time.Time      `json:"next_scan_at"`
	LastScanAt          *time.Time      `json:"last_scan_at"`
	InactiveAfterMisses int32           `json:"inactive_after_misses"`
	NotifyBaseline      bool            `json:"notify_baseline"`
	BaselineDone        bool            `json:"baseline_done"`
	CreatedAt           time.Time       `json:"created_at"`
	Targets             []targetDTO     `json:"targets"`
	Exclusions          []string        `json:"exclusions"`
	Tools               map[string]bool `json:"tools"`
	// VulnPolicy is the project's own Nuclei template policy; null = the global settings apply.
	VulnPolicy json.RawMessage `json:"vuln_policy"`
	Counts     map[string]int  `json:"counts"`
	ActiveScan *scanDTO        `json:"active_scan"`
	LastScan   *scanDTO        `json:"last_scan"`
}

type projectInput struct {
	Name                string   `json:"name"`
	Description         string   `json:"description"`
	Tags                []string `json:"tags"`
	Timezone            string   `json:"timezone"`
	Status              string   `json:"status"`
	MaxIntrusiveness    *int     `json:"max_intrusiveness"`
	ScanIntervalSeconds *int     `json:"scan_interval_seconds"`
	InactiveAfterMisses *int     `json:"inactive_after_misses"`
	NotifyBaseline      bool     `json:"notify_baseline"`
	Targets             []struct {
		Value             string `json:"value"`
		IncludeSubdomains *bool  `json:"include_subdomains"`
	} `json:"targets"`
	Exclusions []string        `json:"exclusions"`
	Tools      map[string]bool `json:"tools"`
	// VulnPolicy overrides the global Nuclei template policy for this project (severities,
	// include_tags, exclude_tags, exclude_templates). null or absent: follow the global settings.
	VulnPolicy map[string]any `json:"vuln_policy"`
}

type validatedProject struct {
	in         projectInput
	tags       []string
	interval   *int32
	misses     int32
	intrusive  int32
	targets    []scope.Target
	exclusions []scope.Exclusion
	policy     []byte // validated project template policy as JSON; nil = follow global
}

func validateProject(in projectInput) (validatedProject, map[string]string) {
	v := validatedProject{in: in, misses: defaultInactiveMiss, intrusive: 1}
	errs := map[string]string{}
	v.in.Name = strings.TrimSpace(in.Name)
	if !validDisplayName(v.in.Name) || utf8.RuneCountInString(v.in.Name) > 80 {
		errs["name"] = "Enter a project name of 1 to 80 characters."
	}
	if utf8.RuneCountInString(in.Description) > 1000 || !utf8.ValidString(in.Description) {
		errs["description"] = "The description can be at most 1000 characters."
	}
	seenTag := map[string]bool{}
	for _, t := range in.Tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || seenTag[t] {
			continue
		}
		if !tagRe.MatchString(t) {
			errs["tags"] = fmt.Sprintf("Tag %q is not valid: use lower-case letters, digits and hyphens (at most 30 characters).", t)
			break
		}
		seenTag[t] = true
		v.tags = append(v.tags, t)
	}
	if len(v.tags) > 10 {
		errs["tags"] = "At most 10 tags."
	}
	if v.tags == nil {
		v.tags = []string{}
	}
	if v.in.Timezone == "" {
		v.in.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(v.in.Timezone); err != nil || len(v.in.Timezone) > 64 {
		errs["timezone"] = "Choose a valid time zone, for example UTC or Europe/Berlin."
	}
	switch v.in.Status {
	case "":
		v.in.Status = "active"
	case "active", "paused", "archived":
	default:
		errs["status"] = "Choose active, paused or archived."
	}
	if in.MaxIntrusiveness != nil {
		if *in.MaxIntrusiveness < 0 || *in.MaxIntrusiveness > 3 {
			errs["max_intrusiveness"] = "Choose passive only (0), DNS resolution (1), DNS plus HTTP probing and port scanning (2), or all of that plus vulnerability checks (3)."
		}
		v.intrusive = int32(*in.MaxIntrusiveness)
	}
	if in.VulnPolicy != nil {
		if _, has := in.VulnPolicy["allow_intrusive"]; has {
			errs["vuln_policy"] = "Disruptive templates can only be allowed globally, by an administrator, on the Tools page."
		} else if clean, perr := tools.Validate(tools.NucleiPolicyDescriptor, in.VulnPolicy); perr != nil {
			keys := make([]string, 0, len(perr))
			for k := range perr {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			errs["vuln_policy"] = keys[0] + ": " + perr[keys[0]]
		} else {
			only := map[string]any{}
			for k := range in.VulnPolicy {
				only[k] = clean[k]
			}
			if sev, ok := only["severities"].([]string); ok && len(sev) == 0 {
				errs["vuln_policy"] = "severities: choose at least one severity, or the vulnerability check would run nothing."
			}
			v.policy, _ = json.Marshal(only)
		}
	}
	if in.ScanIntervalSeconds != nil {
		if *in.ScanIntervalSeconds < minScanInterval || *in.ScanIntervalSeconds > maxScanInterval {
			errs["scan_interval_seconds"] = "The interval must be between 5 minutes and 30 days."
		} else {
			n := int32(*in.ScanIntervalSeconds)
			v.interval = &n
		}
	}
	if in.InactiveAfterMisses != nil {
		if *in.InactiveAfterMisses < 1 || *in.InactiveAfterMisses > 20 {
			errs["inactive_after_misses"] = "Enter a number of checks between 1 and 20."
		}
		v.misses = int32(*in.InactiveAfterMisses)
	}
	if len(in.Targets) == 0 {
		errs["targets"] = "Add at least one target."
	} else if len(in.Targets) > maxTargets {
		errs["targets"] = fmt.Sprintf("At most %d targets per project.", maxTargets)
	} else {
		seen := map[string]bool{}
		for i, t := range in.Targets {
			pt, err := scope.ParseTarget(t.Value)
			if err != nil {
				errs["targets"] = fmt.Sprintf("Target %d (%s): %s.", i+1, shorten(t.Value), err.Error())
				break
			}
			if t.IncludeSubdomains != nil {
				pt.IncludeSubdomains = *t.IncludeSubdomains
			}
			if pt.Type == scope.TypeRootDomain {
				pt.IncludeSubdomains = true
			}
			if key := pt.Type + "|" + pt.Value; !seen[key] {
				seen[key] = true
				v.targets = append(v.targets, pt)
			}
		}
	}
	if len(in.Exclusions) > maxTargets {
		errs["exclusions"] = fmt.Sprintf("At most %d exclusions per project.", maxTargets)
	} else {
		seen := map[string]bool{}
		for i, e := range in.Exclusions {
			if strings.TrimSpace(e) == "" {
				continue
			}
			pe, err := scope.ParseExclusion(e)
			if err != nil {
				errs["exclusions"] = fmt.Sprintf("Exclusion %d (%s): %s.", i+1, shorten(e), err.Error())
				break
			}
			if key := pe.Kind + "|" + pe.Value; !seen[key] {
				seen[key] = true
				v.exclusions = append(v.exclusions, pe)
			}
		}
	}
	for id := range in.Tools {
		if _, ok := tools.Lookup(id); !ok {
			errs["tools"] = fmt.Sprintf("Unknown tool %q.", shorten(id))
		}
	}
	return v, errs
}

func shorten(s string) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "?")
	if len(s) > 60 {
		return s[:60] + "…"
	}
	return s
}

// saveProjectChildren replaces targets, exclusions and per-project tool choices.
func saveProjectChildren(ctx context.Context, q *db.Queries, id uuid.UUID, v validatedProject) error {
	if err := q.SetProjectVulnPolicy(ctx, db.SetProjectVulnPolicyParams{Policy: v.policy, ID: id}); err != nil {
		return err
	}
	if err := q.DeleteTargets(ctx, id); err != nil {
		return err
	}
	for _, t := range v.targets {
		if err := q.InsertTarget(ctx, db.InsertTargetParams{ID: uuid.Must(uuid.NewV7()), ProjectID: id, Type: t.Type, Value: t.Value, IncludeSubdomains: t.IncludeSubdomains}); err != nil {
			return err
		}
	}
	if err := q.DeleteExclusions(ctx, id); err != nil {
		return err
	}
	for _, e := range v.exclusions {
		if err := q.InsertExclusion(ctx, db.InsertExclusionParams{ID: uuid.Must(uuid.NewV7()), ProjectID: id, Kind: e.Kind, Value: e.Value}); err != nil {
			return err
		}
	}
	if err := q.DeleteProjectTools(ctx, id); err != nil {
		return err
	}
	for _, d := range tools.Registry() {
		if err := q.EnsureTool(ctx, db.EnsureToolParams{ID: d.ID, Enabled: true, Config: []byte("{}")}); err != nil {
			return err
		}
		enabled, ok := v.in.Tools[d.ID]
		if !ok {
			enabled = d.DefaultEnabled
		}
		if err := q.InsertProjectTool(ctx, db.InsertProjectToolParams{ProjectID: id, ToolID: d.ID, Enabled: enabled}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) projectDTO(ctx context.Context, p db.Project, full bool) (projectDTO, error) {
	out := projectDTO{ID: p.ID, Name: p.Name, Slug: p.Slug, Description: p.Description, Tags: p.Tags, Timezone: p.Timezone, Status: p.Status,
		MaxIntrusiveness: p.MaxIntrusiveness, ScanIntervalSeconds: p.ScanIntervalSeconds, NextScanAt: p.NextScanAt, LastScanAt: p.LastScanAt,
		InactiveAfterMisses: p.InactiveAfterMisses, NotifyBaseline: p.NotifyBaseline, BaselineDone: p.BaselineDone, CreatedAt: p.CreatedAt,
		Targets: []targetDTO{}, Exclusions: []string{}, Tools: map[string]bool{}, Counts: map[string]int{}}
	if len(p.VulnPolicy) > 0 {
		out.VulnPolicy = json.RawMessage(p.VulnPolicy)
	} else {
		out.VulnPolicy = json.RawMessage("null")
	}
	if out.Tags == nil {
		out.Tags = []string{}
	}
	targets, err := s.q.ListTargets(ctx, p.ID)
	if err != nil {
		return out, err
	}
	for _, t := range targets {
		out.Targets = append(out.Targets, targetDTO{Type: t.Type, Value: t.Value, IncludeSubdomains: t.IncludeSubdomains})
	}
	summary, err := s.q.AssetSummary(ctx, &p.ID)
	if err != nil {
		return out, err
	}
	for _, r := range summary {
		if r.Status == "active" {
			out.Counts[r.Type] += int(r.Total)
			if r.Type == "subdomain" && r.Verification == "verified" {
				out.Counts["verified_subdomains"] += int(r.Total)
			}
		} else {
			out.Counts["inactive"] += int(r.Total)
		}
	}
	active, err := s.q.ListScans(ctx, db.ListScansParams{ProjectID: &p.ID, ActiveOnly: boolPtr(true), RowLimit: 1})
	if err != nil {
		return out, err
	}
	if len(active) == 1 {
		d := toScanDTO(active[0])
		out.ActiveScan = &d
	}
	if last, err := s.q.LastFinishedScan(ctx, &p.ID); err == nil {
		d := scanDTO{Recovery: last.Recovery, ID: last.ID, ProjectID: last.ProjectID, ProjectName: last.ProjectName, Trigger: last.Trigger, State: last.State,
			IsBaseline: last.IsBaseline, CreatedAt: last.CreatedAt, StartedAt: last.StartedAt, FinishedAt: last.FinishedAt, Error: last.Error,
			Stats: rawOrEmpty(last.Stats), Progress: 100}
		out.LastScan = &d
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return out, err
	}
	if !full {
		return out, nil
	}
	ex, err := s.q.ListExclusions(ctx, p.ID)
	if err != nil {
		return out, err
	}
	for _, e := range ex {
		out.Exclusions = append(out.Exclusions, e.Value)
	}
	pts, err := s.q.ListProjectTools(ctx, p.ID)
	if err != nil {
		return out, err
	}
	chosen := map[string]bool{}
	set := map[string]bool{}
	for _, pt := range pts {
		chosen[pt.ToolID], set[pt.ToolID] = pt.Enabled, true
	}
	for _, d := range tools.Registry() {
		if set[d.ID] {
			out.Tools[d.ID] = chosen[d.ID]
		} else {
			out.Tools[d.ID] = d.DefaultEnabled
		}
	}
	return out, nil
}

func boolPtr(b bool) *bool { return &b }

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request, _ *Principal) {
	rows, err := s.q.ListProjects(r.Context())
	if err != nil {
		s.internalError(w, r, "list projects", err)
		return
	}
	out := make([]projectDTO, 0, len(rows))
	for _, p := range rows {
		d, err := s.projectDTO(r.Context(), p, false)
		if err != nil {
			s.internalError(w, r, "load project", err)
			return
		}
		out = append(out, d)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) loadProject(w http.ResponseWriter, r *http.Request) (db.Project, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such project.", nil)
		return db.Project{}, false
	}
	p, err := s.q.GetProject(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such project.", nil)
		return db.Project{}, false
	}
	if err != nil {
		s.internalError(w, r, "load project", err)
		return db.Project{}, false
	}
	return p, true
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request, _ *Principal) {
	p, ok := s.loadProject(w, r)
	if !ok {
		return
	}
	d, err := s.projectDTO(r.Context(), p, true)
	if err != nil {
		s.internalError(w, r, "load project", err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in projectInput
	if !decodeJSON(w, r, &in) {
		return
	}
	v, errs := validateProject(in)
	if len(errs) > 0 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", errs)
		return
	}
	ctx := r.Context()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.internalError(w, r, "begin", err)
		return
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	q := s.q.WithTx(tx)
	base := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(v.in.Name), "-"), "-")
	if base == "" {
		base = "project"
	}
	if len(base) > 50 {
		base = base[:50]
	}
	var next *time.Time
	if v.interval != nil && v.in.Status == "active" {
		now := time.Now() // a scheduled project gets its first (baseline) scan right away
		next = &now
	}
	var created db.Project
	for i := 0; i < 20; i++ {
		slug := base
		if i > 0 {
			slug = fmt.Sprintf("%s-%d", base, i+1)
		}
		sp, _ := tx.Begin(ctx)
		created, err = s.q.WithTx(sp).CreateProject(ctx, db.CreateProjectParams{ID: uuid.Must(uuid.NewV7()), Name: v.in.Name, Slug: slug,
			Description: v.in.Description, Tags: v.tags, Timezone: v.in.Timezone, MaxIntrusiveness: v.intrusive,
			ScanIntervalSeconds: v.interval, NextScanAt: next, InactiveAfterMisses: v.misses, NotifyBaseline: v.in.NotifyBaseline, CreatedBy: &p.User.ID})
		if err == nil {
			err = sp.Commit(ctx)
			break
		}
		_ = sp.Rollback(ctx)
		if !isUniqueViolation(err) {
			break
		}
	}
	if err != nil {
		s.internalError(w, r, "create project", err)
		return
	}
	if err := saveProjectChildren(ctx, q, created.ID, v); err != nil {
		s.internalError(w, r, "save project scope", err)
		return
	}
	s.audit(r, q, p, "project.create", "project", created.ID.String(), "success", map[string]any{
		"name": created.Name, "targets": len(v.targets), "exclusions": len(v.exclusions), "max_intrusiveness": v.intrusive})
	if err := tx.Commit(ctx); err != nil {
		s.internalError(w, r, "commit", err)
		return
	}
	d, err := s.projectDTO(ctx, created, true)
	if err != nil {
		s.internalError(w, r, "load project", err)
		return
	}
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request, p *Principal) {
	cur, ok := s.loadProject(w, r)
	if !ok {
		return
	}
	var in projectInput
	if !decodeJSON(w, r, &in) {
		return
	}
	v, errs := validateProject(in)
	if len(errs) > 0 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", errs)
		return
	}
	ctx := r.Context()
	// Plan the next run: keep it when the interval is unchanged, otherwise count from now
	// (or run immediately if the project has never been scanned).
	next := cur.NextScanAt
	switch {
	case v.interval == nil || v.in.Status != "active":
		next = nil
	case cur.ScanIntervalSeconds == nil || *cur.ScanIntervalSeconds != *v.interval || cur.NextScanAt == nil:
		t := time.Now()
		if cur.LastScanAt != nil {
			t = t.Add(time.Duration(*v.interval) * time.Second)
		}
		next = &t
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.internalError(w, r, "begin", err)
		return
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	q := s.q.WithTx(tx)
	before, _ := s.q.ListTargets(ctx, cur.ID)
	updated, err := q.UpdateProject(ctx, db.UpdateProjectParams{Name: v.in.Name, Description: v.in.Description, Tags: v.tags, Timezone: v.in.Timezone,
		Status: v.in.Status, MaxIntrusiveness: v.intrusive, ScanIntervalSeconds: v.interval, NextScanAt: next,
		InactiveAfterMisses: v.misses, NotifyBaseline: v.in.NotifyBaseline, ID: cur.ID})
	if err != nil {
		s.internalError(w, r, "update project", err)
		return
	}
	if err := saveProjectChildren(ctx, q, cur.ID, v); err != nil {
		s.internalError(w, r, "save project scope", err)
		return
	}
	// Scope changes are security-relevant: record exactly what was added and removed.
	had, has := map[string]bool{}, map[string]bool{}
	for _, t := range before {
		had[t.Value] = true
	}
	var added, removed []string
	for _, t := range v.targets {
		has[t.Value] = true
		if !had[t.Value] {
			added = append(added, t.Value)
		}
	}
	for _, t := range before {
		if !has[t.Value] {
			removed = append(removed, t.Value)
		}
	}
	s.audit(r, q, p, "project.update", "project", cur.ID.String(), "success", map[string]any{
		"targets_added": added, "targets_removed": removed, "status": v.in.Status,
		"max_intrusiveness": map[string]any{"before": cur.MaxIntrusiveness, "after": v.intrusive}})
	if err := tx.Commit(ctx); err != nil {
		s.internalError(w, r, "commit", err)
		return
	}
	d, err := s.projectDTO(ctx, updated, true)
	if err != nil {
		s.internalError(w, r, "load project", err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// handleValidateTargets checks target lines without storing anything (wizard and file import).
func (s *Server) handleValidateTargets(w http.ResponseWriter, r *http.Request, _ *Principal) {
	var in struct {
		Lines []string `json:"lines"`
		Kind  string   `json:"kind"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if len(in.Lines) > 2000 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "At most 2000 lines can be checked at once.", nil)
		return
	}
	type result struct {
		Input string `json:"input"`
		OK    bool   `json:"ok"`
		Type  string `json:"type,omitempty"`
		Value string `json:"value,omitempty"`
		Error string `json:"error,omitempty"`
	}
	out := make([]result, 0, len(in.Lines))
	for _, line := range in.Lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		res := result{Input: shorten(line)}
		if in.Kind == "exclusion" {
			if e, err := scope.ParseExclusion(line); err != nil {
				res.Error = upperFirst(err.Error())
			} else {
				res.OK, res.Type, res.Value = true, e.Kind, e.Value
			}
		} else if t, err := scope.ParseTarget(line); err != nil {
			res.Error = upperFirst(err.Error())
		} else {
			res.OK, res.Type, res.Value = true, t.Type, t.Value
		}
		out = append(out, res)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// handleDeleteProject removes a project with everything Watchtower holds about it: targets and
// exclusions, assets, scans, events, findings, deliveries and the channels that belong only to it.
// It cannot be undone, so the request must repeat the project's name, and it is refused while a scan
// of the project is queued or running.
func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request, p *Principal) {
	project, ok := s.loadProject(w, r)
	if !ok {
		return
	}
	var in struct {
		ConfirmName string `json:"confirm_name"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.ConfirmName) != project.Name {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{"confirm_name": "Type the project's name exactly to confirm."})
		return
	}
	ctx := r.Context()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.internalError(w, r, "begin", err)
		return
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	var active, assets, scans, findings int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM scans WHERE project_id = $1 AND state IN ('QUEUED', 'RUNNING')),
		(SELECT count(*) FROM assets WHERE project_id = $1), (SELECT count(*) FROM scans WHERE project_id = $1),
		(SELECT count(*) FROM vulnerabilities WHERE project_id = $1)`, project.ID).Scan(&active, &assets, &scans, &findings); err != nil {
		s.internalError(w, r, "count project data", err)
		return
	}
	if active > 0 {
		writeProblem(w, r, http.StatusConflict, "A scan of this project is queued or running. Cancel it, wait until it has stopped, then delete the project.", nil)
		return
	}
	if _, err := tx.Exec(ctx, `DELETE FROM projects WHERE id = $1`, project.ID); err != nil {
		s.internalError(w, r, "delete project", err)
		return
	}
	s.audit(r, s.q.WithTx(tx), p, "project.delete", "project", project.ID.String(), "success", map[string]any{
		"name": project.Name, "assets": assets, "scans": scans, "vulnerabilities": findings})
	if err := tx.Commit(ctx); err != nil {
		s.internalError(w, r, "commit", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
