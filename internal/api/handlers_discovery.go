package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/notify"
	"github.com/watchtower-easm/watchtower/internal/scansnap"
	"github.com/watchtower-easm/watchtower/internal/scope"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/tools"
)

func rawOrEmpty(b []byte) json.RawMessage {
	if len(b) == 0 {
		return json.RawMessage("{}")
	}
	return json.RawMessage(b)
}

// ---------- query helpers ----------

func queryUUID(r *http.Request, name string) (*uuid.UUID, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil, true
	}
	id, err := uuid.Parse(v)
	if err != nil {
		return nil, false
	}
	return &id, true
}

func queryEnum(r *http.Request, name string, allowed ...string) (*string, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil, true
	}
	for _, a := range allowed {
		if a == v {
			return &v, true
		}
	}
	return nil, false
}

func queryLimit(r *http.Request, def, max int) (int, bool) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > max {
		return 0, false
	}
	return n, true
}

// queryOffset reads "offset": how many rows to skip, for pages reached by number. A list is read
// either this way or with the "before" cursor.
func queryOffset(r *http.Request) (int32, bool) {
	v := r.URL.Query().Get("offset")
	if v == "" {
		return 0, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 1_000_000 {
		return 0, false
	}
	return int32(n), true
}

func badQuery(w http.ResponseWriter, r *http.Request) {
	writeProblem(w, r, http.StatusBadRequest, "A query parameter has an invalid value.", nil)
}

// ---------- scans ----------

type scanDTO struct {
	ID              uuid.UUID       `json:"id"`
	ProjectID       uuid.UUID       `json:"project_id"`
	ProjectName     string          `json:"project_name"`
	Trigger         string          `json:"trigger"`
	State           string          `json:"state"`
	IsBaseline      bool            `json:"is_baseline"`
	Attempt         int32           `json:"attempt"`
	CancelRequested bool            `json:"cancel_requested"`
	CurrentStep     string          `json:"current_step"`
	Error           string          `json:"error"`
	Stats           json.RawMessage `json:"stats"`
	CreatedAt       time.Time       `json:"created_at"`
	StartedAt       *time.Time      `json:"started_at"`
	FinishedAt      *time.Time      `json:"finished_at"`
	ToolsTotal      int32           `json:"tools_total"`
	ToolsDone       int32           `json:"tools_done"`
	// Progress is the share of planned tool executions that have ended (0–100). It is derived
	// from real execution state, never from elapsed time.
	Progress int `json:"progress"`
	// Recovery says what happened when the scan was interrupted: "" (it was not), "restored" (it
	// started again from the state saved before it) or "lost" (that state was gone: the scan failed
	// and the next scan of the project sets a new starting point).
	Recovery string `json:"recovery"`
}

func progressOf(state string, done, total int32) int {
	switch state {
	case "QUEUED":
		return 0
	case "RUNNING":
		if total == 0 {
			return 0
		}
		return int(done * 100 / total)
	}
	return 100
}

func toScanDTO(s db.ListScansRow) scanDTO {
	return scanDTO{Recovery: s.Recovery, ID: s.ID, ProjectID: s.ProjectID, ProjectName: s.ProjectName, Trigger: s.Trigger, State: s.State, IsBaseline: s.IsBaseline,
		Attempt: s.Attempt, CancelRequested: s.CancelRequested, CurrentStep: s.CurrentStep, Error: s.Error, Stats: rawOrEmpty(s.Stats),
		CreatedAt: s.CreatedAt, StartedAt: s.StartedAt, FinishedAt: s.FinishedAt, ToolsTotal: s.ToolsTotal, ToolsDone: s.ToolsDone,
		Progress: progressOf(s.State, s.ToolsDone, s.ToolsTotal)}
}

func (s *Server) handleStartScan(w http.ResponseWriter, r *http.Request, p *Principal) {
	project, ok := s.loadProject(w, r)
	if !ok {
		return
	}
	if project.Status == "archived" {
		writeProblem(w, r, http.StatusConflict, "This project is archived. Reactivate it before scanning.", nil)
		return
	}
	scan, err := s.q.CreateScan(r.Context(), db.CreateScanParams{ID: uuid.Must(uuid.NewV7()), ProjectID: project.ID, Trigger: "manual",
		IsBaseline: !project.BaselineDone, RequestedBy: &p.User.ID, TimeoutSeconds: int32(tools.ScanTimeout(s.workerLimits(r.Context()).ScanTimeout, project.MaxIntrusiveness) / time.Second),
		MaxAttempts: int32(s.cfg.Worker.ScanMaxAttempts)})
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusConflict, "This project already has a scan queued or running.", nil)
		return
	}
	if err != nil {
		s.internalError(w, r, "create scan", err)
		return
	}
	s.audit(r, s.q, p, "scan.start", "scan", scan.ID.String(), "success", map[string]any{"project_id": project.ID.String(), "project": project.Name})
	writeJSON(w, http.StatusAccepted, map[string]any{"id": scan.ID, "state": scan.State})
}

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request, _ *Principal) {
	project, ok1 := queryUUID(r, "project_id")
	before, ok2 := queryUUID(r, "before")
	limit, ok3 := queryLimit(r, 50, 200)
	offset, ok4 := queryOffset(r)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		badQuery(w, r)
		return
	}
	var active *bool
	if r.URL.Query().Get("active") == "true" {
		active = boolPtr(true)
	}
	rows, err := s.q.ListScans(r.Context(), db.ListScansParams{ProjectID: project, ActiveOnly: active, Before: before, RowLimit: int32(limit + 1), RowOffset: offset})
	if err != nil {
		s.internalError(w, r, "list scans", err)
		return
	}
	total, err := s.q.CountScans(r.Context(), db.CountScansParams{ProjectID: project, ActiveOnly: active})
	if err != nil {
		s.internalError(w, r, "count scans", err)
		return
	}
	var next *uuid.UUID
	if len(rows) > limit {
		rows = rows[:limit]
		next = &rows[limit-1].ID
	}
	out := make([]scanDTO, 0, len(rows))
	for _, row := range rows {
		out = append(out, toScanDTO(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "next_cursor": next, "total": total})
}

type toolExecutionDTO struct {
	ID          uuid.UUID  `json:"id"`
	Seq         int32      `json:"seq"`
	ModuleID    string     `json:"module_id"`
	ToolID      string     `json:"tool_id"`
	Input       string     `json:"input"`
	ToolVersion string     `json:"tool_version"`
	State       string     `json:"state"`
	Detail      string     `json:"detail"`
	StartedAt   *time.Time `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at"`
	ExitCode    *int32     `json:"exit_code"`
	Findings    int32      `json:"findings"`
	Rejected    int32      `json:"rejected"`
	Error       string     `json:"error"`
	StderrTail  string     `json:"stderr_tail"`
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request, _ *Principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such scan.", nil)
		return
	}
	scan, err := s.q.GetScan(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such scan.", nil)
		return
	}
	if err != nil {
		s.internalError(w, r, "load scan", err)
		return
	}
	execs, err := s.q.ListToolExecutions(r.Context(), id)
	if err != nil {
		s.internalError(w, r, "load tool executions", err)
		return
	}
	var done int32
	out := make([]toolExecutionDTO, 0, len(execs))
	for _, e := range execs {
		if e.State != "PENDING" && e.State != "RUNNING" {
			done++
		}
		out = append(out, toolExecutionDTO{ID: e.ID, Seq: e.Seq, ModuleID: e.ModuleID, ToolID: e.ToolID, Input: e.Input, ToolVersion: e.ToolVersion,
			State: e.State, Detail: e.Detail, StartedAt: e.StartedAt, FinishedAt: e.FinishedAt, ExitCode: e.ExitCode, Findings: e.Findings,
			Rejected: e.Rejected, Error: e.Error, StderrTail: e.StderrTail})
	}
	total := int32(len(execs))
	dto := scanDTO{ID: scan.ID, ProjectID: scan.ProjectID, ProjectName: scan.ProjectName, Trigger: scan.Trigger, State: scan.State,
		IsBaseline: scan.IsBaseline, Attempt: scan.Attempt, CancelRequested: scan.CancelRequested, CurrentStep: scan.CurrentStep, Error: scan.Error,
		Stats: rawOrEmpty(scan.Stats), CreatedAt: scan.CreatedAt, StartedAt: scan.StartedAt, FinishedAt: scan.FinishedAt,
		ToolsTotal: total, ToolsDone: done, Progress: progressOf(scan.State, done, total), Recovery: scan.Recovery}
	writeJSON(w, http.StatusOK, map[string]any{"scan": dto, "tool_executions": out, "server_time": time.Now().UTC()})
}

func (s *Server) handleCancelScan(w http.ResponseWriter, r *http.Request, p *Principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such scan.", nil)
		return
	}
	ctx := r.Context()
	if _, err := s.q.GetScan(ctx, id); errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such scan.", nil)
		return
	} else if err != nil {
		s.internalError(w, r, "load scan", err)
		return
	}
	// A queued scan is cancelled on the spot; one that has run before and waits to run again is
	// put back to the state before it (scansnap.CancelQueued). A running scan is asked to stop.
	var n int64
	cancelled, err := scansnap.CancelQueued(ctx, s.pool, id)
	if cancelled {
		n = 1
	} else if err == nil {
		n, err = s.q.RequestScanCancel(ctx, id)
	}
	if err != nil {
		s.internalError(w, r, "cancel scan", err)
		return
	}
	if n == 0 {
		writeProblem(w, r, http.StatusConflict, "This scan has already finished.", nil)
		return
	}
	s.audit(r, s.q, p, "scan.cancel", "scan", id.String(), "success", nil)
	w.WriteHeader(http.StatusAccepted)
}

// ---------- assets ----------

type assetDTO struct {
	ID             uuid.UUID       `json:"id"`
	ProjectID      uuid.UUID       `json:"project_id"`
	ProjectName    string          `json:"project_name"`
	Type           string          `json:"type"`
	Value          string          `json:"value"`
	RootDomain     string          `json:"root_domain"`
	Status         string          `json:"status"`
	Verification   string          `json:"verification"`
	ScopeStatus    string          `json:"scope_status"`
	FirstSeenAt    time.Time       `json:"first_seen_at"`
	LastSeenAt     time.Time       `json:"last_seen_at"`
	LastVerifiedAt *time.Time      `json:"last_verified_at"`
	MissedChecks   int32           `json:"missed_checks"`
	Attributes     json.RawMessage `json:"attributes"`
	Tools          []string        `json:"tools"`
	// Profile is present for hostnames that have been resolved; nil otherwise.
	Profile *profileDTO `json:"profile"`
}

// profileDTO is what probing found out about a hostname.
type profileDTO struct {
	IPs            []string        `json:"ips"`
	CDNChecked     bool            `json:"cdn_checked"`
	CDNName        string          `json:"cdn_name"`
	HTTPCheckedAt  *time.Time      `json:"http_checked_at"`
	HTTPUp         bool            `json:"http_up"`
	HTTPStatus     int32           `json:"http_status"`
	HTTPURL        string          `json:"http_url"`
	HTTPTitle      string          `json:"http_title"`
	HTTPServer     string          `json:"http_server"`
	HTTPEndpoints  json.RawMessage `json:"http_endpoints,omitempty"`
	PortsCheckedAt *time.Time      `json:"ports_checked_at"`
	PortsSkipped   string          `json:"ports_skipped"`
	Ports          []int32         `json:"ports"`
	Tech           []string        `json:"tech"`
	Services       []string        `json:"services"`
	// PortServices: what the service scan found on the non-web ports (detail view only).
	PortServices      json.RawMessage `json:"port_services,omitempty"`
	ServicesCheckedAt *time.Time      `json:"services_checked_at,omitempty"`
}

func nz[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

var serviceFilterRe = regexp.MustCompile(`^[a-z0-9][a-z0-9 ._+#/:-]{0,59}$`)

// "host" selects everything that is probed: hostnames, and IP addresses that are hosts of their own
// (address and range targets).
var assetTypes = []string{"host", "root_domain", "subdomain", "ip_address", "dns_record"}

var statusPatternChars = regexp.MustCompile(`^[0-9xX|()\[\]^$.*+?{},\\d-]{1,60}$`)

// statusPattern turns the HTTP status filter into an anchored regular expression that is matched
// against the three digits of the status code. Accepted: an exact code (404), a class (4xx), or a
// regular expression over digits such as 30[12], 4.. , 5\d\d or 200|404|5xx. "x" stands for any
// digit. Only digits and regular-expression punctuation are allowed, and the result must compile.
func statusPattern(in string) (string, bool) {
	in = strings.TrimSpace(in)
	if !statusPatternChars.MatchString(in) {
		return "", false
	}
	// "d" is only meaningful as \d
	if strings.Contains(strings.ReplaceAll(in, `\d`, ""), "d") || strings.Contains(strings.ReplaceAll(in, `\d`, ""), `\`) {
		return "", false
	}
	p := strings.NewReplacer(`\d`, "[0-9]", "x", "[0-9]", "X", "[0-9]").Replace(in)
	p = "^(?:" + p + ")$"
	if _, err := regexp.Compile(p); err != nil {
		return "", false
	}
	return p, true
}

func (s *Server) assetFilters(r *http.Request) (db.ListAssetsParams, bool) {
	var f db.ListAssetsParams
	var ok [7]bool
	q := r.URL.Query()
	if v := strings.ToLower(strings.TrimSpace(q.Get("service"))); v != "" {
		if !serviceFilterRe.MatchString(v) {
			return f, false
		}
		f.Service = &v
	}
	if v := q.Get("port"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			return f, false
		}
		p := int32(n)
		f.Port = &p
	}
	switch q.Get("cdn") {
	case "":
	case "yes":
		f.Cdn = boolPtr(true)
	case "no":
		f.Cdn = boolPtr(false)
	default:
		return f, false
	}
	switch q.Get("http") {
	case "":
	case "up":
		f.HttpUp = boolPtr(true)
	case "down":
		f.HttpUp = boolPtr(false)
	default:
		return f, false
	}
	if v := q.Get("http_status"); v != "" {
		re, ok := statusPattern(v)
		if !ok {
			return f, false
		}
		f.HttpStatusRe = &re
	}
	f.ProjectID, ok[0] = queryUUID(r, "project_id")
	f.Type, ok[1] = queryEnum(r, "type", assetTypes...)
	f.Status, ok[2] = queryEnum(r, "status", "active", "inactive")
	f.ScopeStatus, ok[3] = queryEnum(r, "scope", "in_scope", "out_of_scope", "excluded")
	f.Verification, ok[4] = queryEnum(r, "verification", "verified", "unverified")
	f.Before, ok[5] = queryUUID(r, "before")
	ok[6] = true
	if v := r.URL.Query().Get("tool"); v != "" {
		if _, known := tools.Lookup(v); !known {
			ok[6] = false
		}
		f.Tool = &v
	}
	for _, o := range ok {
		if !o {
			return f, false
		}
	}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		if len(q) > 200 {
			return f, false
		}
		// Escape LIKE wildcards so the search text is matched literally.
		q = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(q))
		f.Search = &q
	}
	if v := r.URL.Query().Get("new_within_hours"); v != "" {
		h, err := strconv.Atoi(v)
		if err != nil || h < 1 || h > 24*365 {
			return f, false
		}
		t := time.Now().Add(-time.Duration(h) * time.Hour)
		f.SeenSince = &t
	}
	return f, true
}

func toAssetDTO(a db.ListAssetsRow) assetDTO {
	t := a.Tools
	if t == nil {
		t = []string{}
	}
	d := assetDTO{ID: a.ID, ProjectID: a.ProjectID, ProjectName: a.ProjectName, Type: a.Type, Value: a.Value, RootDomain: a.RootDomain,
		Status: a.Status, Verification: a.Verification, ScopeStatus: a.ScopeStatus, FirstSeenAt: a.FirstSeenAt, LastSeenAt: a.LastSeenAt,
		LastVerifiedAt: a.LastVerifiedAt, MissedChecks: a.MissedChecks, Attributes: rawOrEmpty(a.Attributes), Tools: t}
	if a.HasProfile {
		d.Profile = &profileDTO{IPs: nz(a.Ips), CDNChecked: a.CdnChecked, CDNName: a.CdnName, HTTPCheckedAt: a.HttpCheckedAt, HTTPUp: a.HttpUp,
			HTTPStatus: a.HttpStatus, HTTPURL: a.HttpUrl, HTTPTitle: a.HttpTitle, HTTPServer: a.HttpServer, PortsCheckedAt: a.PortsCheckedAt,
			PortsSkipped: a.PortsSkipped, Ports: nz(a.Ports), Tech: nz(a.Tech), Services: nz(a.Services)}
	}
	return d
}

// handleAssetServices lists the technologies and services seen on hosts, for the filter.
func (s *Server) handleAssetServices(w http.ResponseWriter, r *http.Request, _ *Principal) {
	project, ok := queryUUID(r, "project_id")
	if !ok {
		badQuery(w, r)
		return
	}
	rows, err := s.q.ListServiceFacets(r.Context(), project)
	if err != nil {
		s.internalError(w, r, "list services", err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{"name": row.Name, "hosts": row.Hosts})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request, _ *Principal) {
	f, ok := s.assetFilters(r)
	limit, ok2 := queryLimit(r, 50, 200)
	offset, ok3 := queryOffset(r)
	if !ok || !ok2 || !ok3 {
		badQuery(w, r)
		return
	}
	f.RowLimit, f.RowOffset = int32(limit+1), offset
	rows, err := s.q.ListAssets(r.Context(), f)
	if err != nil {
		s.internalError(w, r, "list assets", err)
		return
	}
	total, err := s.q.CountAssets(r.Context(), db.CountAssetsParams{ProjectID: f.ProjectID, Type: f.Type, Status: f.Status, ScopeStatus: f.ScopeStatus,
		Verification: f.Verification, Search: f.Search, Tool: f.Tool, SeenSince: f.SeenSince,
		Service: f.Service, Port: f.Port, Cdn: f.Cdn, HttpUp: f.HttpUp, HttpStatusRe: f.HttpStatusRe})
	if err != nil {
		s.internalError(w, r, "count assets", err)
		return
	}
	var next *uuid.UUID
	if len(rows) > limit {
		rows = rows[:limit]
		next = &rows[limit-1].ID
	}
	out := make([]assetDTO, 0, len(rows))
	for _, a := range rows {
		out = append(out, toAssetDTO(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "next_cursor": next, "total": total})
}

// csvSafe neutralises spreadsheet formula injection: values a spreadsheet would evaluate are
// prefixed with an apostrophe.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// An export holds at most exportLimit rows and is read from the database exportPage rows at a time.
const (
	exportLimit = 50000
	exportPage  = 1000
)

// handleExportAssets writes the assets that match the filters as CSV.
//
// An export is complete or it is visibly not. It is refused before anything is sent when it would
// hold more rows than an export may, or when the first rows cannot be read. Once rows are going
// out, the answer's status can no longer be changed, so a failure then (the database, or the client
// going away) ends the connection without the end-of-data mark: the browser reports a failed
// download instead of saving a short file. The audit record is written when the export has ended,
// with what happened and how many rows left the server.
func (s *Server) handleExportAssets(w http.ResponseWriter, r *http.Request, p *Principal) {
	f, ok := s.assetFilters(r)
	if !ok {
		badQuery(w, r)
		return
	}
	ctx := r.Context()
	// The audit record must be written also when the client has gone away.
	detached := r.WithContext(context.WithoutCancel(ctx))
	// The query string is the client's: only a bounded part of it goes into the audit log.
	query := r.URL.RawQuery
	if len(query) > 1000 {
		query = query[:1000] + "…"
	}
	failed := func(sent int, reason string) {
		s.audit(detached, s.q, p, "asset.export", "", "", "failure", map[string]any{"query": query, "rows_sent": sent, "error": reason})
	}
	total, err := s.q.CountAssets(ctx, db.CountAssetsParams{ProjectID: f.ProjectID, Type: f.Type, Status: f.Status, ScopeStatus: f.ScopeStatus,
		Verification: f.Verification, Search: f.Search, Tool: f.Tool, SeenSince: f.SeenSince,
		Service: f.Service, Port: f.Port, Cdn: f.Cdn, HttpUp: f.HttpUp, HttpStatusRe: f.HttpStatusRe})
	if err != nil {
		failed(0, "could not count the assets")
		s.internalError(w, r, "count assets for export", err)
		return
	}
	if total > exportLimit {
		failed(0, fmt.Sprintf("%d assets match; an export holds at most %d", total, exportLimit))
		writeProblem(w, r, http.StatusUnprocessableEntity, fmt.Sprintf("This export would hold %s assets. One export holds at most %s. "+
			"Narrow the filters, for example to one project or one type, and export in parts.", thousands(total), thousands(exportLimit)), nil)
		return
	}
	f.Before, f.RowLimit = nil, exportPage
	rows, err := s.q.ListAssets(ctx, f)
	if err != nil {
		failed(0, "could not read the assets")
		s.internalError(w, r, "list assets for export", err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="watchtower-assets.csv"`)
	// How many rows the file holds when it is complete, for clients that want to check.
	w.Header().Set("X-Watchtower-Export-Rows", strconv.FormatInt(total, 10))
	cw := csv.NewWriter(w)
	sent := 0
	abort := func(reason string, err error) {
		s.log.Error("asset export ended before it was complete", "rows_sent", sent, "reason", reason, "error", fmt.Sprint(err))
		failed(sent, reason)
		panic(http.ErrAbortHandler) // closes the connection without ending the body
	}
	_ = cw.Write([]string{"project", "type", "value", "status", "verification", "scope", "first_seen_utc", "last_seen_utc", "sources",
		"ip_addresses", "cdn", "http_status", "open_ports", "technologies"})
	for {
		for _, a := range rows {
			_ = cw.Write([]string{csvSafe(a.ProjectName), a.Type, csvSafe(a.Value), a.Status, a.Verification, a.ScopeStatus,
				a.FirstSeenAt.UTC().Format(time.RFC3339), a.LastSeenAt.UTC().Format(time.RFC3339), strings.Join(a.Tools, " "),
				strings.Join(a.Ips, " "), csvSafe(a.CdnName), httpCell(a), portsCell(a.Ports), csvSafe(strings.Join(a.Tech, "; "))})
		}
		cw.Flush()
		if err := cw.Error(); err != nil {
			abort("the download was interrupted", err)
		}
		sent += len(rows)
		if len(rows) < exportPage {
			break
		}
		last := rows[len(rows)-1].ID
		f.Before = &last
		if rows, err = s.q.ListAssets(ctx, f); err != nil {
			if ctx.Err() != nil {
				abort("the download was interrupted", err)
			}
			abort("could not read the assets", err)
		}
		// Assets found by a scan while the export runs are newer than its first row and are not
		// part of it; this guards against the export growing past its limit all the same.
		if len(rows) > 0 && sent >= exportLimit {
			abort("more assets than an export holds", nil)
		}
	}
	s.audit(detached, s.q, p, "asset.export", "", "", "success", map[string]any{"query": query, "rows": sent})
}

// thousands writes a count the way the interface does: 50,001.
func thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func httpCell(a db.ListAssetsRow) string {
	switch {
	case a.HttpCheckedAt == nil:
		return ""
	case !a.HttpUp:
		return "down"
	}
	return strconv.Itoa(int(a.HttpStatus))
}

func portsCell(ports []int32) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(int(p)))
	}
	return strings.Join(parts, " ")
}

func (s *Server) handleGetAsset(w http.ResponseWriter, r *http.Request, _ *Principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such asset.", nil)
		return
	}
	ctx := r.Context()
	a, err := s.q.GetAsset(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such asset.", nil)
		return
	}
	if err != nil {
		s.internalError(w, r, "load asset", err)
		return
	}
	sources, err1 := s.q.ListAssetSources(ctx, id)
	relations, err2 := s.q.ListAssetRelations(ctx, id)
	observations, err3 := s.q.ListAssetObservations(ctx, id)
	events, err4 := s.q.ListEvents(ctx, db.ListEventsParams{AssetID: &id, RowLimit: 50})
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		s.internalError(w, r, "load asset details", err)
		return
	}
	type sourceDTO struct {
		Tool             string    `json:"tool"`
		Provider         string    `json:"provider"`
		FirstSeenAt      time.Time `json:"first_seen_at"`
		LastSeenAt       time.Time `json:"last_seen_at"`
		ObservationCount int32     `json:"observation_count"`
	}
	type relationDTO struct {
		Relation    string    `json:"relation"`
		Direction   string    `json:"direction"`
		ID          uuid.UUID `json:"id"`
		Type        string    `json:"type"`
		Value       string    `json:"value"`
		Status      string    `json:"status"`
		ScopeStatus string    `json:"scope_status"`
		LastSeenAt  time.Time `json:"last_seen_at"`
	}
	type observationDTO struct {
		ID         uuid.UUID       `json:"id"`
		ScanID     uuid.UUID       `json:"scan_id"`
		Tool       string          `json:"tool"`
		Provider   string          `json:"provider"`
		ObservedAt time.Time       `json:"observed_at"`
		Attributes json.RawMessage `json:"attributes"`
	}
	out := map[string]any{
		"asset": assetDTO{ID: a.ID, ProjectID: a.ProjectID, ProjectName: a.ProjectName, Type: a.Type, Value: a.Value, RootDomain: a.RootDomain,
			Status: a.Status, Verification: a.Verification, ScopeStatus: a.ScopeStatus, FirstSeenAt: a.FirstSeenAt, LastSeenAt: a.LastSeenAt,
			LastVerifiedAt: a.LastVerifiedAt, MissedChecks: a.MissedChecks, Attributes: rawOrEmpty(a.Attributes), Tools: []string{}},
	}
	sd := make([]sourceDTO, 0, len(sources))
	for _, x := range sources {
		sd = append(sd, sourceDTO{Tool: x.ToolID, Provider: x.Provider, FirstSeenAt: x.FirstSeenAt, LastSeenAt: x.LastSeenAt, ObservationCount: x.ObservationCount})
	}
	rd := make([]relationDTO, 0, len(relations))
	for _, x := range relations {
		rd = append(rd, relationDTO{Relation: x.Relation, Direction: x.Direction, ID: x.ID, Type: x.Type, Value: x.Value, Status: x.Status,
			ScopeStatus: x.ScopeStatus, LastSeenAt: x.LastSeenAt})
	}
	od := make([]observationDTO, 0, len(observations))
	for _, x := range observations {
		od = append(od, observationDTO{ID: x.ID, ScanID: x.ScanID, Tool: x.ToolID, Provider: x.Provider, ObservedAt: x.ObservedAt, Attributes: rawOrEmpty(x.Attributes)})
	}
	ed := make([]eventDTO, 0, len(events))
	for _, x := range events {
		ed = append(ed, toEventDTO(x))
	}
	if hp, err := s.q.GetHostProfile(ctx, id); err == nil {
		p := &profileDTO{IPs: nz(hp.Ips), CDNChecked: hp.CdnChecked, CDNName: hp.CdnName, HTTPCheckedAt: hp.HttpCheckedAt, HTTPURL: hp.HttpUrl,
			HTTPTitle: hp.HttpTitle, HTTPServer: hp.HttpServer, HTTPEndpoints: rawOrEmpty(hp.HttpEndpoints), PortsCheckedAt: hp.PortsCheckedAt,
			PortsSkipped: hp.PortsSkipped, Ports: nz(hp.Ports), Tech: nz(hp.Tech), Services: nz(hp.Services)}
		p.PortServices, p.ServicesCheckedAt = rawOrEmpty(hp.PortServices), hp.ServicesCheckedAt
		if hp.HttpUp != nil {
			p.HTTPUp = *hp.HttpUp
		}
		if hp.HttpStatus != nil {
			p.HTTPStatus = *hp.HttpStatus
		}
		out["profile"] = p
		out["assessment"] = map[string]any{"status": hp.VulnStatus, "detail": hp.VulnDetail, "checked_at": hp.VulnCheckedAt,
			"templates_version": hp.VulnTemplatesVersion}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		s.internalError(w, r, "load host profile", err)
		return
	}
	// Whether a picture of the host's web page exists (the image itself has its own address).
	if si, err := s.q.GetScreenshotInfo(ctx, id); err == nil {
		out["screenshot"] = map[string]any{"available": si.HasImage, "url": si.Url, "taken_at": si.TakenAt, "tried_at": si.TriedAt, "error": si.Error}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		s.internalError(w, r, "load screenshot info", err)
		return
	}
	// Web server addresses that serve this name although DNS does not point it at them.
	vh, err := s.q.ListAssetVHosts(ctx, id)
	if err != nil {
		s.internalError(w, r, "load virtual hosts", err)
		return
	}
	vhd := make([]map[string]any, 0, len(vh))
	for _, v := range vh {
		vhd = append(vhd, map[string]any{"ip": v.Ip, "port": v.Port, "scheme": v.Scheme, "kind": v.Kind, "status": v.Status, "title": v.Title,
			"bytes": v.Bytes, "first_seen_at": v.FirstSeenAt, "last_seen_at": v.LastSeenAt})
	}
	out["vhosts"] = vhd
	vulns, err := s.q.ListVulnerabilities(ctx, db.ListVulnerabilitiesParams{AssetID: &id, RowLimit: 200})
	if err != nil {
		s.internalError(w, r, "load vulnerabilities", err)
		return
	}
	vd := make([]vulnDTO, 0, len(vulns))
	for _, v := range vulns {
		vd = append(vd, toVulnDTO(v))
	}
	out["vulnerabilities"] = vd
	out["sources"], out["relations"], out["observations"], out["events"] = sd, rd, od, ed
	writeJSON(w, http.StatusOK, out)
}

// handlePromoteAsset is the explicit, audited way to bring a discovered out-of-scope hostname into a
// project's scope: it adds the name as a target (that name only, not names beneath it) and queues a
// scan of the project. Nothing discovered ever becomes a scan target without this deliberate step.
func (s *Server) handlePromoteAsset(w http.ResponseWriter, r *http.Request, p *Principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such asset.", nil)
		return
	}
	ctx := r.Context()
	a, err := s.q.GetAsset(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such asset.", nil)
		return
	}
	if err != nil {
		s.internalError(w, r, "load asset", err)
		return
	}
	switch {
	case a.Type != "subdomain" && a.Type != "root_domain":
		writeProblem(w, r, http.StatusUnprocessableEntity, "Only hostnames can be added to the scope this way.", nil)
		return
	case a.ScopeStatus == "in_scope":
		writeProblem(w, r, http.StatusConflict, "This name is already in scope.", nil)
		return
	case a.ScopeStatus == "excluded":
		writeProblem(w, r, http.StatusConflict, "This name matches one of the project's exclusions. Remove the exclusion first (Projects → Edit).", nil)
		return
	}
	t, err := scope.ParseTarget(a.Value)
	if err != nil || (t.Type != scope.TypeSubdomain && t.Type != scope.TypeRootDomain) {
		writeProblem(w, r, http.StatusUnprocessableEntity, "This name cannot be a target.", nil)
		return
	}
	project, err := s.q.GetProject(ctx, a.ProjectID)
	if err != nil {
		s.internalError(w, r, "load project", err)
		return
	}
	existing, err := s.q.ListTargets(ctx, a.ProjectID)
	if err != nil {
		s.internalError(w, r, "list targets", err)
		return
	}
	if len(existing) >= maxTargets {
		writeProblem(w, r, http.StatusConflict, fmt.Sprintf("The project already has the maximum of %d targets.", maxTargets), nil)
		return
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.internalError(w, r, "begin", err)
		return
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	q := s.q.WithTx(tx)
	// Always "this name only": promoting one third-party hostname must not pull in everything beneath it.
	if _, err := q.InsertTargetIfAbsent(ctx, db.InsertTargetIfAbsentParams{ID: uuid.Must(uuid.NewV7()), ProjectID: a.ProjectID, Type: "subdomain", Value: t.Value, IncludeSubdomains: false}); err != nil {
		s.internalError(w, r, "add target", err)
		return
	}
	if err := q.SetAssetScope(ctx, db.SetAssetScopeParams{ScopeStatus: "in_scope", ID: a.ID}); err != nil {
		s.internalError(w, r, "update asset scope", err)
		return
	}
	s.audit(r, q, p, "scope.promote", "asset", a.ID.String(), "success", map[string]any{"project_id": a.ProjectID.String(), "project": project.Name, "target_added": t.Value})
	if err := tx.Commit(ctx); err != nil {
		s.internalError(w, r, "commit", err)
		return
	}
	out := map[string]any{"target": t.Value, "project_id": a.ProjectID, "scan_started": false}
	if project.Status != "archived" {
		scan, err := s.q.CreateScan(ctx, db.CreateScanParams{ID: uuid.Must(uuid.NewV7()), ProjectID: a.ProjectID, Trigger: "manual",
			IsBaseline: !project.BaselineDone, RequestedBy: &p.User.ID, TimeoutSeconds: int32(tools.ScanTimeout(s.workerLimits(r.Context()).ScanTimeout, project.MaxIntrusiveness) / time.Second),
			MaxAttempts: int32(s.cfg.Worker.ScanMaxAttempts)})
		switch {
		case errors.Is(err, pgx.ErrNoRows): // a scan is already active; it or the next one will pick the new target up
		case err != nil:
			s.internalError(w, r, "create scan", err)
			return
		default:
			out["scan_started"], out["scan_id"] = true, scan.ID
			s.audit(r, s.q, p, "scan.start", "scan", scan.ID.String(), "success", map[string]any{"project_id": a.ProjectID.String(), "reason": "scope.promote"})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ---------- events ----------

type eventDTO struct {
	ID          uuid.UUID       `json:"id"`
	ProjectID   uuid.UUID       `json:"project_id"`
	ProjectName string          `json:"project_name"`
	Type        string          `json:"type"`
	Severity    string          `json:"severity"`
	AssetID     *uuid.UUID      `json:"asset_id"`
	AssetValue  string          `json:"asset_value"`
	AssetType   string          `json:"asset_type"`
	ScanID      *uuid.UUID      `json:"scan_id"`
	OccurredAt  time.Time       `json:"occurred_at"`
	Summary     string          `json:"summary"`
	Previous    json.RawMessage `json:"previous"`
	Current     json.RawMessage `json:"current"`
	Source      json.RawMessage `json:"source"`
	Baseline    bool            `json:"baseline"`
}

func toEventDTO(e db.ListEventsRow) eventDTO {
	return eventDTO{ID: e.ID, ProjectID: e.ProjectID, ProjectName: e.ProjectName, Type: e.Type, Severity: e.Severity, AssetID: e.AssetID,
		AssetValue: e.AssetValue, AssetType: e.AssetType, ScanID: e.ScanID, OccurredAt: e.OccurredAt, Summary: e.Summary,
		Previous: rawOrEmpty(e.Previous), Current: rawOrEmpty(e.Current), Source: rawOrEmpty(e.Source), Baseline: e.Baseline}
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request, _ *Principal) {
	project, ok1 := queryUUID(r, "project_id")
	scan, ok2 := queryUUID(r, "scan_id")
	before, ok3 := queryUUID(r, "before")
	typ, ok4 := queryEnum(r, "type", notify.AllEventTypes...)
	limit, ok5 := queryLimit(r, 50, 200)
	offset, ok6 := queryOffset(r)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		badQuery(w, r)
		return
	}
	rows, err := s.q.ListEvents(r.Context(), db.ListEventsParams{ProjectID: project, Type: typ, ScanID: scan, Before: before, RowLimit: int32(limit + 1), RowOffset: offset})
	if err != nil {
		s.internalError(w, r, "list events", err)
		return
	}
	total, err := s.q.CountEvents(r.Context(), db.CountEventsParams{ProjectID: project, Type: typ, ScanID: scan})
	if err != nil {
		s.internalError(w, r, "count events", err)
		return
	}
	var next *uuid.UUID
	if len(rows) > limit {
		rows = rows[:limit]
		next = &rows[limit-1].ID
	}
	out := make([]eventDTO, 0, len(rows))
	for _, e := range rows {
		out = append(out, toEventDTO(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "next_cursor": next, "total": total})
}

// ---------- dashboard ----------

func (s *Server) workerHealth(r *http.Request) (alive int, slots, used int32, err error) {
	workers, err := s.q.ListWorkers(r.Context())
	if err != nil {
		return 0, 0, 0, err
	}
	for _, wk := range workers {
		if time.Since(wk.LastHeartbeatAt) < 60*time.Second {
			alive++
			slots += wk.SlotsTotal
			used += wk.SlotsUsed
		}
	}
	return alive, slots, used, nil
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request, _ *Principal) {
	ctx := r.Context()
	projects, err := s.q.CountProjects(ctx)
	if err != nil {
		s.internalError(w, r, "dashboard", err)
		return
	}
	summary, err1 := s.q.AssetSummary(ctx, nil)
	scans, err2 := s.q.ScanStateCounts(ctx)
	growth, err3 := s.q.AssetGrowth(ctx, nil)
	sources, err4 := s.q.SourceDistribution(ctx, nil)
	deliveries, err5 := s.q.DeliveryStateCounts(ctx)
	recent, err6 := s.q.ListEvents(ctx, db.ListEventsParams{RowLimit: 60})
	active, err7 := s.q.ListScans(ctx, db.ListScansParams{ActiveOnly: boolPtr(true), RowLimit: 10})
	nextAt, err8 := s.q.NextScheduledScan(ctx)
	changes, err9 := s.q.CountRecentEvents(ctx)
	alive, slots, used, err10 := s.workerHealth(r)
	since := time.Now().Add(-24 * time.Hour)
	newAssets, err11 := s.q.CountAssets(ctx, db.CountAssetsParams{Type: strPtr("subdomain"), SeenSince: &since})
	toolStatus, err12 := s.q.ListToolStatus(ctx)
	if err := errors.Join(err1, err2, err3, err4, err5, err6, err7, err8, err9, err10, err11, err12); err != nil {
		s.internalError(w, r, "dashboard", err)
		return
	}
	assets := map[string]int{}
	for _, row := range summary {
		n := int(row.Total)
		if row.Type == "subdomain" || row.Type == "root_domain" {
			assets["hostnames"] += n
			if row.Status == "inactive" {
				assets["inactive_hostnames"] += n
			} else if row.Verification == "verified" {
				assets["verified_hostnames"] += n
			}
			if row.ScopeStatus != "in_scope" {
				assets["out_of_scope_hostnames"] += n
			}
		}
		assets[row.Type] += n
	}
	assets["new_subdomains_24h"] = int(newAssets)
	activeDTO := make([]scanDTO, 0, len(active))
	for _, a := range active {
		activeDTO = append(activeDTO, toScanDTO(a))
	}
	var last *scanDTO
	if l, err := s.q.LastFinishedScan(ctx, nil); err == nil {
		last = &scanDTO{Recovery: l.Recovery, ID: l.ID, ProjectID: l.ProjectID, ProjectName: l.ProjectName, Trigger: l.Trigger, State: l.State, IsBaseline: l.IsBaseline,
			CreatedAt: l.CreatedAt, StartedAt: l.StartedAt, FinishedAt: l.FinishedAt, Error: l.Error, Stats: rawOrEmpty(l.Stats), Progress: 100}
	}
	var next *time.Time
	if nextAt.Unix() > 0 {
		next = &nextAt
	}
	events := make([]eventDTO, 0, 12)
	for _, e := range recent {
		if len(events) == 12 {
			break
		}
		if !strings.HasPrefix(e.Type, "SCAN_") && e.Type != "ASSET_VERIFIED" {
			events = append(events, toEventDTO(e))
		}
	}
	toolsOK, toolsMissing := 0, 0
	for _, t := range toolStatus {
		if t.Installed {
			toolsOK++
		} else {
			toolsMissing++
		}
	}
	// New subdomains per day, with the projects they belong to (largest first).
	type share struct {
		ID    uuid.UUID `json:"id"`
		Name  string    `json:"name"`
		Total int32     `json:"total"`
	}
	type point struct {
		Day      string  `json:"day"`
		Total    int32   `json:"total"`
		Projects []share `json:"projects"`
	}
	gp := make([]point, 0, len(growth))
	for _, g := range growth {
		day := g.Day.UTC().Format("2006-01-02")
		if n := len(gp); n == 0 || gp[n-1].Day != day {
			gp = append(gp, point{Day: day, Projects: []share{}})
		}
		last := &gp[len(gp)-1]
		last.Total += g.Total
		last.Projects = append(last.Projects, share{ID: g.ProjectID, Name: g.ProjectName, Total: g.Total})
	}
	// Newly open ports per day, in the same shape.
	ports, err := s.q.PortGrowth(ctx)
	if err != nil {
		s.internalError(w, r, "dashboard", err)
		return
	}
	pp := make([]point, 0, len(ports))
	for _, g := range ports {
		day := g.Day.UTC().Format("2006-01-02")
		if n := len(pp); n == 0 || pp[n-1].Day != day {
			pp = append(pp, point{Day: day, Projects: []share{}})
		}
		last := &pp[len(pp)-1]
		last.Total += g.Total
		last.Projects = append(last.Projects, share{ID: g.ProjectID, Name: g.ProjectName, Total: g.Total})
	}
	srcOut := make([]map[string]any, 0, len(sources))
	for _, x := range sources {
		srcOut = append(srcOut, map[string]any{"tool": x.ToolID, "assets": x.Assets})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"server_time":   time.Now().UTC(),
		"projects":      map[string]any{"total": projects.Total, "active": projects.Active},
		"assets":        assets,
		"scans":         map[string]any{"queued": scans.Queued, "running": scans.Running, "failed_24h": scans.Failed24h, "completed_24h": scans.Completed24h},
		"changes_24h":   changes,
		"discovery":     map[string]any{"active_scans": activeDTO, "last_scan": last, "next_scan_at": next},
		"workers":       map[string]any{"alive": alive, "slots_total": slots, "slots_used": used},
		"tools":         map[string]any{"installed": toolsOK, "missing": toolsMissing},
		"notifications": map[string]any{"delivered_24h": deliveries.Delivered24h, "failed_24h": deliveries.Failed24h, "pending": deliveries.Pending},
		"asset_growth":  gp,
		"sources":       srcOut,
		"port_growth":   pp,
		"recent_events": events,
	})
}

func strPtr(s string) *string { return &s }

// ---------- vulnerabilities ----------

type vulnDTO struct {
	ID          uuid.UUID  `json:"id"`
	ProjectID   uuid.UUID  `json:"project_id"`
	ProjectName string     `json:"project_name"`
	AssetID     uuid.UUID  `json:"asset_id"`
	Host        string     `json:"host"`
	TemplateID  string     `json:"template_id"`
	Name        string     `json:"name"`
	Severity    string     `json:"severity"`
	Status      string     `json:"status"`
	MatchedAt   string     `json:"matched_at"`
	Matcher     string     `json:"matcher"`
	Description string     `json:"description"`
	Tags        []string   `json:"tags"`
	References  []string   `json:"references"`
	Extracted   []string   `json:"extracted"`
	FirstSeenAt time.Time  `json:"first_seen_at"`
	LastSeenAt  time.Time  `json:"last_seen_at"`
	ResolvedAt  *time.Time `json:"resolved_at"`
	// Which templates and engine produced the finding (as of the last time it was reported).
	TemplatesVersion string     `json:"templates_version"`
	EngineVersion    string     `json:"engine_version"`
	Triage           string     `json:"triage"`
	TriageNote       string     `json:"triage_note"`
	TriageAt         *time.Time `json:"triage_at"`
}

func toVulnDTO(v db.ListVulnerabilitiesRow) vulnDTO {
	return vulnDTO{ID: v.ID, ProjectID: v.ProjectID, ProjectName: v.ProjectName, AssetID: v.AssetID, Host: v.Host, TemplateID: v.TemplateID,
		Name: v.Name, Severity: v.Severity, Status: v.Status, MatchedAt: v.MatchedAt, Matcher: v.Matcher, Description: v.Description,
		Tags: nz(v.Tags), References: nz(v.Refs), Extracted: nz(v.Extracted), FirstSeenAt: v.FirstSeenAt, LastSeenAt: v.LastSeenAt, ResolvedAt: v.ResolvedAt,
		TemplatesVersion: v.TemplatesVersion, EngineVersion: v.EngineVersion, Triage: v.Triage, TriageNote: v.TriageNote, TriageAt: v.TriageAt}
}

// handleListVulnerabilities lists findings of the vulnerability check, most severe first, with the
// number of open findings per severity for the same project filter.
func (s *Server) handleListVulnerabilities(w http.ResponseWriter, r *http.Request, _ *Principal) {
	project, ok1 := queryUUID(r, "project_id")
	asset, ok2 := queryUUID(r, "asset_id")
	status, ok3 := queryEnum(r, "status", "open", "resolved")
	severity, ok4 := queryEnum(r, "severity", notify.Severities...)
	triage, ok6 := queryEnum(r, "triage", "none", "accepted_risk", "false_positive")
	limit, ok5 := queryLimit(r, 200, 1000)
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || len(search) > 200 {
		badQuery(w, r)
		return
	}
	params := db.ListVulnerabilitiesParams{ProjectID: project, AssetID: asset, Status: status, Severity: severity, Triage: triage, RowLimit: int32(limit)}
	if search != "" {
		params.Search = &search
	}
	rows, err := s.q.ListVulnerabilities(r.Context(), params)
	if err != nil {
		s.internalError(w, r, "list vulnerabilities", err)
		return
	}
	counts, err := s.q.VulnerabilityCounts(r.Context(), project)
	if err != nil {
		s.internalError(w, r, "count vulnerabilities", err)
		return
	}
	open := map[string]int32{}
	for _, sev := range notify.Severities {
		open[sev] = 0
	}
	for _, c := range counts {
		open[c.Severity] = c.Open
	}
	out := make([]vulnDTO, 0, len(rows))
	for _, v := range rows {
		out = append(out, toVulnDTO(v))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "open_by_severity": open, "truncated": len(rows) == limit})
}
