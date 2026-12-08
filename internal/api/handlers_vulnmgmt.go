package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/notify"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/tools"
)

// ---------- Nuclei: installation state, template catalogue, updates ----------

func (s *Server) nucleiGlobal(r *http.Request) (tools.Config, bool) {
	d, _ := tools.Lookup("nuclei")
	row, err := s.q.GetTool(r.Context(), "nuclei")
	if err != nil {
		return tools.ParseStored(d, nil), true
	}
	return tools.ParseStored(d, row.Config), row.Enabled
}

// handleNucleiStatus describes the Nuclei installation: versions, last update, catalogue
// statistics, and the global template policy with the number of templates it selects.
func (s *Server) handleNucleiStatus(w http.ResponseWriter, r *http.Request, _ *Principal) {
	ctx := r.Context()
	st, err := s.q.GetNucleiState(ctx)
	if err != nil {
		s.internalError(w, r, "nuclei state", err)
		return
	}
	facets, err := s.q.NucleiTemplateFacets(ctx)
	if err != nil {
		s.internalError(w, r, "nuclei facets", err)
		return
	}
	type facet struct {
		Name  string `json:"name"`
		Count int32  `json:"count"`
	}
	groups := map[string][]facet{"severity": {}, "protocol": {}, "category": {}, "tag": {}}
	for _, f := range facets {
		groups[f.Kind] = append(groups[f.Kind], facet{f.Name, f.N})
	}
	for _, k := range []string{"severity", "protocol", "category", "tag"} {
		g := groups[k]
		sort.SliceStable(g, func(i, j int) bool {
			return g[i].Count > g[j].Count || g[i].Count == g[j].Count && g[i].Name < g[j].Name
		})
	}
	cfg, enabled := s.nucleiGlobal(r)
	pol := tools.ResolveNucleiPolicy(cfg, nil)
	selected, err := s.q.CountPolicyTemplates(ctx, db.CountPolicyTemplatesParams{Severities: pol.Severities, IncludeTags: pol.IncludeTags,
		ExcludeTags: pol.ExcludeTags, ExcludeIds: pol.ExcludeIDs})
	if err != nil {
		s.internalError(w, r, "count policy templates", err)
		return
	}
	d, _ := tools.Lookup("nuclei")
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":            enabled,
		"pinned_version":     d.PinnedVersion,
		"engine_version":     st.EngineVersion,
		"templates_version":  st.TemplatesVersion,
		"indexed_version":    st.IndexedVersion,
		"templates_total":    st.TemplatesTotal,
		"last_update_ok_at":  st.UpdatedAt,
		"last_check_at":      st.CheckedAt,
		"version_changed_at": st.ChangedAt,
		"last_error":         st.LastError,
		"state":              st.State,
		"update_requested":   st.UpdateRequestedAt != nil,
		"worker_id":          st.WorkerID,
		"facets":             groups,
		"policy": map[string]any{"severities": pol.Severities, "include_tags": pol.IncludeTags, "exclude_tags": pol.ExcludeTags,
			"exclude_templates": pol.ExcludeIDs, "allow_intrusive": cfg.Bool("allow_intrusive"), "selected_templates": selected,
			"protocols": []string{"http"}},
		"update_before_scan": cfg.Bool("update_before_scan"),
		"auto_update_hours":  cfg.Int("auto_update_hours"),
	})
}

type templateDTO struct {
	Path        string   `json:"path"`
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Protocol    string   `json:"protocol"`
	Category    string   `json:"category"`
	Tags        []string `json:"tags"`
	Authors     []string `json:"authors"`
	Description string   `json:"description"`
	References  []string `json:"references"`
	Verified    bool     `json:"verified"`
	// Runs: whether the global policy would run this template. WhyNot explains a false.
	Runs   bool   `json:"runs"`
	WhyNot string `json:"why_not"`
}

func policyVerdict(t db.NucleiTemplate, pol tools.NucleiPolicy) (bool, string) {
	has := func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	}
	switch {
	case t.Protocol != "http":
		return false, "only HTTP templates run (this one is " + t.Protocol + ")"
	case has(pol.ExcludeIDs, t.TemplateID):
		return false, "disabled individually"
	case !has(pol.Severities, t.Severity):
		return false, "severity " + t.Severity + " is not selected"
	}
	for _, tag := range t.Tags {
		if has(pol.ExcludeTags, tag) {
			if has(tools.DisruptiveTags, tag) {
				return false, "disruptive (tag " + tag + "): needs explicit authorization"
			}
			return false, "tag " + tag + " is excluded"
		}
	}
	if len(pol.IncludeTags) > 0 {
		for _, tag := range t.Tags {
			if has(pol.IncludeTags, tag) {
				return true, ""
			}
		}
		return false, "has none of the required tags"
	}
	return true, ""
}

func (s *Server) handleListNucleiTemplates(w http.ResponseWriter, r *http.Request, _ *Principal) {
	q := r.URL.Query()
	severity, ok1 := queryEnum(r, "severity", "info", "low", "medium", "high", "critical", "unknown")
	limit, ok2 := queryLimit(r, 50, 200)
	offset, err := strconv.Atoi(q.Get("offset"))
	if q.Get("offset") == "" {
		offset, err = 0, nil
	}
	opt := func(name string, max int) (*string, bool) {
		v := strings.TrimSpace(q.Get(name))
		if v == "" {
			return nil, true
		}
		return &v, len(v) <= max
	}
	protocol, ok3 := opt("protocol", 30)
	category, ok4 := opt("category", 60)
	tag, ok5 := opt("tag", 50)
	search, ok6 := opt("q", 100)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || err != nil || offset < 0 || offset > 500000 {
		badQuery(w, r)
		return
	}
	if tag != nil {
		lower := strings.ToLower(*tag)
		tag = &lower
	}
	ctx := r.Context()
	rows, err := s.q.ListNucleiTemplates(ctx, db.ListNucleiTemplatesParams{Severity: severity, Protocol: protocol, Category: category, Tag: tag,
		Search: search, RowOffset: int32(offset), RowLimit: int32(limit)})
	if err != nil {
		s.internalError(w, r, "list templates", err)
		return
	}
	total, err := s.q.CountNucleiTemplates(ctx, db.CountNucleiTemplatesParams{Severity: severity, Protocol: protocol, Category: category, Tag: tag, Search: search})
	if err != nil {
		s.internalError(w, r, "count templates", err)
		return
	}
	cfg, _ := s.nucleiGlobal(r)
	pol := tools.ResolveNucleiPolicy(cfg, nil)
	out := make([]templateDTO, 0, len(rows))
	for _, t := range rows {
		runs, why := policyVerdict(t, pol)
		out = append(out, templateDTO{Path: t.Path, ID: t.TemplateID, Name: t.Name, Severity: t.Severity, Protocol: t.Protocol, Category: t.Category,
			Tags: nz(t.Tags), Authors: nz(t.Authors), Description: t.Description, References: nz(t.Refs), Verified: t.Verified, Runs: runs, WhyNot: why})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "total": total, "offset": offset})
}

// handleNucleiUpdate asks a worker to update the templates now. The worker picks the request up
// within a heartbeat; progress is visible through handleNucleiStatus.
func (s *Server) handleNucleiUpdate(w http.ResponseWriter, r *http.Request, p *Principal) {
	if err := s.q.RequestNucleiUpdate(r.Context(), &p.User.ID); err != nil {
		s.internalError(w, r, "request update", err)
		return
	}
	s.audit(r, s.q, p, "nuclei.update_templates", "tool", "nuclei", "success", nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"requested": true})
}

// ---------- vulnerability management ----------

func (s *Server) loadVulnerability(w http.ResponseWriter, r *http.Request) (db.GetVulnerabilityRow, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such vulnerability.", nil)
		return db.GetVulnerabilityRow{}, false
	}
	v, err := s.q.GetVulnerability(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such vulnerability.", nil)
		return db.GetVulnerabilityRow{}, false
	}
	if err != nil {
		s.internalError(w, r, "load vulnerability", err)
		return db.GetVulnerabilityRow{}, false
	}
	return v, true
}

// handleGetVulnerability returns one finding with the history of scans that reported it.
func (s *Server) handleGetVulnerability(w http.ResponseWriter, r *http.Request, _ *Principal) {
	v, ok := s.loadVulnerability(w, r)
	if !ok {
		return
	}
	sightings, err := s.q.ListVulnerabilitySightings(r.Context(), v.ID)
	if err != nil {
		s.internalError(w, r, "load sightings", err)
		return
	}
	type sighting struct {
		ScanID           uuid.UUID `json:"scan_id"`
		SeenAt           time.Time `json:"seen_at"`
		TemplatesVersion string    `json:"templates_version"`
	}
	hist := make([]sighting, 0, len(sightings))
	for _, x := range sightings {
		hist = append(hist, sighting{x.ScanID, x.SeenAt, x.TemplatesVersion})
	}
	writeJSON(w, http.StatusOK, map[string]any{"vulnerability": toVulnDTO(db.ListVulnerabilitiesRow(v)), "sightings": hist})
}

// handleTriageVulnerability records a person's decision about a finding: accepted risk, false
// positive, or back to none. Triaged findings stay recorded but are not counted as open and are
// not announced again.
func (s *Server) handleTriageVulnerability(w http.ResponseWriter, r *http.Request, p *Principal) {
	v, ok := s.loadVulnerability(w, r)
	if !ok {
		return
	}
	var in struct {
		Triage string `json:"triage"`
		Note   string `json:"note"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	in.Note = strings.TrimSpace(in.Note)
	errs := map[string]string{}
	switch in.Triage {
	case "none", "accepted_risk", "false_positive":
	default:
		errs["triage"] = "Choose none, accepted_risk or false_positive."
	}
	if len(in.Note) > 1000 {
		errs["note"] = "At most 1000 characters."
	}
	if in.Triage != "none" && in.Triage != "" && len(in.Note) < 3 {
		errs["note"] = "Say briefly why (at least 3 characters); the note is kept with the finding."
	}
	if len(errs) > 0 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", errs)
		return
	}
	if _, err := s.q.SetVulnerabilityTriage(r.Context(), db.SetVulnerabilityTriageParams{Triage: in.Triage, Note: in.Note, TriageBy: &p.User.ID, ID: v.ID}); err != nil {
		s.internalError(w, r, "triage vulnerability", err)
		return
	}
	s.audit(r, s.q, p, "vulnerability.triage", "vulnerability", v.ID.String(), "success", map[string]any{
		"host": v.Host, "template_id": v.TemplateID, "before": v.Triage, "after": in.Triage})
	v2, ok := s.loadVulnerability(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, toVulnDTO(db.ListVulnerabilitiesRow(v2)))
}

// ---------- project vulnerability assessment report ----------

type reportHost struct {
	AssetID          uuid.UUID  `json:"asset_id"`
	Host             string     `json:"host"`
	Status           string     `json:"status"` // checked | incomplete | skipped | not_assessed
	Detail           string     `json:"detail"`
	CheckedAt        *time.Time `json:"checked_at"`
	TemplatesVersion string     `json:"templates_version"`
	Open             int        `json:"open"`
	Highest          string     `json:"highest_severity"`
	Findings         []vulnDTO  `json:"findings"`
}

type vulnReport struct {
	GeneratedAt time.Time `json:"generated_at"`
	Project     struct {
		ID   uuid.UUID `json:"id"`
		Name string    `json:"name"`
	} `json:"project"`
	Enabled        bool             `json:"enabled"` // the project permits vulnerability checks
	LastAssessment map[string]any   `json:"last_assessment"`
	Open           map[string]int32 `json:"open_by_severity"`
	Totals         map[string]int32 `json:"totals"`
	Coverage       struct {
		Hosts       int            `json:"hosts"`
		Checked     int            `json:"checked"`
		Incomplete  int            `json:"incomplete"`
		Skipped     int            `json:"skipped"`
		NotAssessed int            `json:"not_assessed"`
		Reasons     map[string]int `json:"reasons"`
	} `json:"coverage"`
	Policy map[string]any `json:"policy"`
	Hosts  []reportHost   `json:"hosts"`
}

var sevRank = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

func (s *Server) buildVulnReport(r *http.Request, project db.Project) (vulnReport, error) {
	ctx := r.Context()
	rep := vulnReport{GeneratedAt: time.Now().UTC(), Enabled: int(project.MaxIntrusiveness) >= tools.Vuln, Open: map[string]int32{}, Totals: map[string]int32{}}
	rep.Project.ID, rep.Project.Name = project.ID, project.Name
	rep.Coverage.Reasons = map[string]int{}
	for _, sev := range notify.Severities {
		rep.Open[sev] = 0
	}
	counts, err := s.q.VulnerabilityCounts(ctx, &project.ID)
	if err != nil {
		return rep, err
	}
	for _, c := range counts {
		rep.Open[c.Severity] = c.Open
	}
	sc, err := s.q.VulnerabilityStatusCounts(ctx, project.ID)
	if err != nil {
		return rep, err
	}
	rep.Totals = map[string]int32{"open": sc.Open, "accepted_risk": sc.AcceptedRisk, "false_positive": sc.FalsePositive, "resolved": sc.Resolved}
	if last, err := s.q.LastVulnScan(ctx, project.ID); err == nil {
		rep.LastAssessment = map[string]any{"scan_id": last.ID, "scan_state": last.State, "state": last.CheckState, "started_at": last.CheckStartedAt,
			"finished_at": last.CheckFinishedAt, "engine_version": last.ToolVersion, "detail": last.Detail}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return rep, err
	}
	cfg, _ := s.nucleiGlobal(r)
	var pp map[string]any
	if len(project.VulnPolicy) > 0 {
		_ = json.Unmarshal(project.VulnPolicy, &pp)
	}
	pol := tools.ResolveNucleiPolicy(cfg, pp)
	rep.Policy = map[string]any{"source": map[bool]string{true: "project", false: "global"}[len(pp) > 0], "severities": pol.Severities,
		"include_tags": pol.IncludeTags, "exclude_tags": pol.ExcludeTags, "exclude_templates": pol.ExcludeIDs}
	hosts, err := s.q.ListProjectHostAssessments(ctx, project.ID)
	if err != nil {
		return rep, err
	}
	vulns, err := s.q.ListVulnerabilities(ctx, db.ListVulnerabilitiesParams{ProjectID: &project.ID, RowLimit: 5000})
	if err != nil {
		return rep, err
	}
	byAsset := map[uuid.UUID][]vulnDTO{}
	for _, v := range vulns {
		byAsset[v.AssetID] = append(byAsset[v.AssetID], toVulnDTO(v))
	}
	rep.Hosts = make([]reportHost, 0, len(hosts))
	for _, h := range hosts {
		rh := reportHost{AssetID: h.ID, Host: h.Value, Status: h.VulnStatus, Detail: h.VulnDetail, CheckedAt: h.VulnCheckedAt,
			TemplatesVersion: h.VulnTemplatesVersion, Findings: byAsset[h.ID]}
		if rh.Findings == nil {
			rh.Findings = []vulnDTO{}
		}
		if rh.Status == "" {
			rh.Status = "not_assessed"
			switch {
			case h.Verification != "verified":
				rh.Detail = "not verified by DNS (for example a wildcard match), so it is not probed"
			case !rep.Enabled:
				rh.Detail = "the project does not run vulnerability checks"
			default:
				rh.Detail = "not reached by a vulnerability check yet"
			}
		}
		for _, f := range rh.Findings {
			if f.Status == "open" && f.Triage == "none" {
				rh.Open++
				if sevRank[f.Severity] > sevRank[rh.Highest] {
					rh.Highest = f.Severity
				}
			}
		}
		rep.Coverage.Hosts++
		switch rh.Status {
		case "checked":
			rep.Coverage.Checked++
		case "incomplete":
			rep.Coverage.Incomplete++
		case "skipped":
			rep.Coverage.Skipped++
		default:
			rep.Coverage.NotAssessed++
		}
		if rh.Status != "checked" {
			rep.Coverage.Reasons[rh.Detail]++
		}
		rep.Hosts = append(rep.Hosts, rh)
	}
	// Hosts with the most severe open findings first, then by name.
	sort.SliceStable(rep.Hosts, func(i, j int) bool {
		a, b := rep.Hosts[i], rep.Hosts[j]
		if sevRank[a.Highest] != sevRank[b.Highest] {
			return sevRank[a.Highest] > sevRank[b.Highest]
		}
		if a.Open != b.Open {
			return a.Open > b.Open
		}
		return a.Host < b.Host
	})
	return rep, nil
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "\r", " ", "<", "&lt;", ">", "&gt;").Replace(s)
}

// reportMarkdown renders the report as a document that can be filed or sent on.
func reportMarkdown(rep vulnReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Vulnerability assessment report — %s\n\n", mdEscape(rep.Project.Name))
	fmt.Fprintf(&b, "Generated %s UTC by Watchtower.\n\n", rep.GeneratedAt.Format("2006-01-02 15:04"))
	if la := rep.LastAssessment; la != nil {
		fin := "still running"
		if t, ok := la["finished_at"].(*time.Time); ok && t != nil {
			fin = t.UTC().Format("2006-01-02 15:04") + " UTC"
		}
		fmt.Fprintf(&b, "Last assessment: %s (%v), Nuclei %v.\n\n", fin, strings.ToLower(fmt.Sprint(la["state"])), la["engine_version"])
		if d := fmt.Sprint(la["detail"]); d != "" {
			fmt.Fprintf(&b, "> %s\n\n", mdEscape(d))
		}
	} else {
		b.WriteString("No vulnerability assessment has run for this project yet.\n\n")
	}
	b.WriteString("## Summary\n\n| Severity | Open |\n|---|---|\n")
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		fmt.Fprintf(&b, "| %s | %d |\n", sev, rep.Open[sev])
	}
	fmt.Fprintf(&b, "\nAccepted risk: %d · False positive: %d · No longer found: %d\n\n", rep.Totals["accepted_risk"], rep.Totals["false_positive"], rep.Totals["resolved"])
	c := rep.Coverage
	fmt.Fprintf(&b, "## Coverage\n\n%d in-scope hostnames: %d checked, %d interrupted, %d skipped, %d not assessed.\n\n", c.Hosts, c.Checked, c.Incomplete, c.Skipped, c.NotAssessed)
	if len(c.Reasons) > 0 {
		reasons := make([]string, 0, len(c.Reasons))
		for k := range c.Reasons {
			reasons = append(reasons, k)
		}
		sort.Strings(reasons)
		for _, k := range reasons {
			fmt.Fprintf(&b, "- %d: %s\n", c.Reasons[k], mdEscape(k))
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Template policy (%v): severities %v; required tags %v; excluded tags %v; %d templates disabled individually.\n\n",
		rep.Policy["source"], rep.Policy["severities"], rep.Policy["include_tags"], rep.Policy["exclude_tags"], len(rep.Policy["exclude_templates"].([]string)))
	b.WriteString("## Findings by host\n\n")
	any := false
	for _, h := range rep.Hosts {
		if len(h.Findings) == 0 {
			continue
		}
		any = true
		fmt.Fprintf(&b, "### %s\n\n| Severity | Finding | Template | Where | Status | First seen | Last seen | Templates |\n|---|---|---|---|---|---|---|---|\n", mdEscape(h.Host))
		for _, f := range h.Findings {
			status := f.Status
			if f.Status == "resolved" {
				status = "no longer found"
			} else if f.Triage != "none" {
				status = strings.ReplaceAll(f.Triage, "_", " ")
			}
			fmt.Fprintf(&b, "| %s | %s | `%s` | %s | %s | %s | %s | %s |\n", f.Severity, mdEscape(f.Name), mdEscape(f.TemplateID), mdEscape(f.MatchedAt), status,
				f.FirstSeenAt.UTC().Format("2006-01-02"), f.LastSeenAt.UTC().Format("2006-01-02"), mdEscape(f.TemplatesVersion))
		}
		b.WriteString("\n")
	}
	if !any {
		b.WriteString("No findings are recorded for this project.\n\n")
	}
	b.WriteString("## Hosts without findings\n\n| Host | Assessment | Detail |\n|---|---|---|\n")
	for _, h := range rep.Hosts {
		if len(h.Findings) == 0 {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", mdEscape(h.Host), strings.ReplaceAll(h.Status, "_", " "), mdEscape(h.Detail))
		}
	}
	b.WriteString("\nA finding is what a template matched; it is evidence, not proof of exploitability. Hosts that were not checked are listed so that the absence of findings is not mistaken for a clean result.\n")
	return b.String()
}

// handleProjectVulnReport returns a project's vulnerability assessment report: JSON by default,
// a Markdown document with ?format=md.
func (s *Server) handleProjectVulnReport(w http.ResponseWriter, r *http.Request, p *Principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such project.", nil)
		return
	}
	format, ok := queryEnum(r, "format", "json", "md")
	if !ok {
		badQuery(w, r)
		return
	}
	project, err := s.q.GetProject(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such project.", nil)
		return
	}
	if err != nil {
		s.internalError(w, r, "load project", err)
		return
	}
	rep, err := s.buildVulnReport(r, project)
	if err != nil {
		s.internalError(w, r, "build report", err)
		return
	}
	if format != nil && *format == "md" {
		s.audit(r, s.q, p, "vulnerability_report.export", "project", project.ID.String(), "success", nil)
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vulnerability-report-%s-%s.md"`, project.Slug, rep.GeneratedAt.Format("20060102")))
		_, _ = w.Write([]byte(reportMarkdown(rep)))
		return
	}
	writeJSON(w, http.StatusOK, rep)
}
