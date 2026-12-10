package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/notify"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)


// Alerts: the changes an operator wants to be told about — a new open port, a new IP address, a new
// vulnerability, a changed HTTP status and a new subdomain. They are the events of those types from
// after a project's first scan; the same list a notification channel puts first in its message.

type alertDTO struct {
	ID          uuid.UUID       `json:"id"`
	Kind        string          `json:"kind"`
	Type        string          `json:"type"`
	Severity    string          `json:"severity"`
	ProjectID   uuid.UUID       `json:"project_id"`
	ProjectName string          `json:"project_name"`
	AssetID     *uuid.UUID      `json:"asset_id"`
	AssetValue  string          `json:"asset_value"`
	AssetType   string          `json:"asset_type"`
	ScanID      *uuid.UUID      `json:"scan_id"`
	OccurredAt  time.Time       `json:"occurred_at"`
	Summary     string          `json:"summary"`
	Previous    json.RawMessage `json:"previous"`
	Current     json.RawMessage `json:"current"`
	// Set when the alert has been closed.
	ClosedAt    *time.Time `json:"closed_at"`
	ClosedBy    string     `json:"closed_by"`
	CloseReason string     `json:"close_reason"`
}

type alertCountDTO struct {
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	LastDay  int32  `json:"last_day"`
	LastWeek int32  `json:"last_week"`
	Total    int32  `json:"total"`
	Closed   int32  `json:"closed"`
}

func alertTypes() (all []string, kindOf, typeOf map[string]string, kinds []string) {
	kindOf, typeOf = map[string]string{}, map[string]string{}
	for _, k := range notify.AlertKinds {
		kinds = append(kinds, k.Kind)
		all = append(all, k.Type)
		kindOf[k.Type], typeOf[k.Kind] = k.Kind, k.Type
	}
	return all, kindOf, typeOf, kinds
}

// handleListAlerts lists the open alerts, or with state=closed the closed ones (the history).
func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request, _ *Principal) {
	allTypes, kindOf, typeOf, kinds := alertTypes()
	project, ok1 := queryUUID(r, "project_id")
	before, ok2 := queryUUID(r, "before")
	kind, ok3 := queryEnum(r, "kind", kinds...)
	limit, ok4 := queryLimit(r, 50, 200)
	state, ok5 := queryEnum(r, "state", "open", "closed")
	offset, ok6 := queryOffset(r)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		badQuery(w, r)
		return
	}
	types := allTypes
	if kind != nil {
		types = []string{typeOf[*kind]}
	}
	closed := state != nil && *state == "closed"
	ctx := r.Context()
	rows, err := s.q.ListAlerts(ctx, db.ListAlertsParams{Types: types, Closed: closed, ProjectID: project, Before: before, RowLimit: int32(limit + 1), RowOffset: offset})
	if err != nil {
		s.internalError(w, r, "list alerts", err)
		return
	}
	var next *uuid.UUID
	if len(rows) > limit {
		rows = rows[:limit]
		next = &rows[limit-1].ID
	}
	items := make([]alertDTO, 0, len(rows))
	for _, e := range rows {
		items = append(items, alertDTO{ID: e.ID, Kind: kindOf[e.Type], Type: e.Type, Severity: e.Severity, ProjectID: e.ProjectID,
			ProjectName: e.ProjectName, AssetID: e.AssetID, AssetValue: e.AssetValue, AssetType: e.AssetType, ScanID: e.ScanID,
			OccurredAt: e.OccurredAt, Summary: e.Summary, Previous: rawOrEmpty(e.Previous), Current: rawOrEmpty(e.Current),
			ClosedAt: e.ClosedAt, ClosedBy: e.ClosedByName, CloseReason: e.CloseReason})
	}
	// The counts ignore the kind and state filters, so the page can show every number at once.
	counted, err := s.q.CountAlerts(ctx, db.CountAlertsParams{Types: allTypes, ProjectID: project})
	if err != nil {
		s.internalError(w, r, "count alerts", err)
		return
	}
	byType := map[string]db.CountAlertsRow{}
	for _, c := range counted {
		byType[c.Type] = c
	}
	counts := make([]alertCountDTO, 0, len(notify.AlertKinds))
	var open, closedTotal, total int32 // total: the alerts the list's own filters match
	for _, k := range notify.AlertKinds {
		c := byType[k.Type]
		if kind == nil || *kind == k.Kind {
			if closed {
				total += c.Closed
			} else {
				total += c.Total
			}
		}
		counts = append(counts, alertCountDTO{Kind: k.Kind, Title: k.Title, LastDay: c.LastDay, LastWeek: c.LastWeek, Total: c.Total, Closed: c.Closed})
		open += c.Total
		closedTotal += c.Closed
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next_cursor": next, "counts": counts, "open": open, "closed": closedTotal, "total": total})
}

func (s *Server) loadAlert(w http.ResponseWriter, r *http.Request) (db.GetAlertRow, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "There is no such alert.", nil)
		return db.GetAlertRow{}, false
	}
	allTypes, _, _, _ := alertTypes()
	a, err := s.q.GetAlert(r.Context(), db.GetAlertParams{ID: id, Types: allTypes})
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "There is no such alert.", nil)
		return db.GetAlertRow{}, false
	}
	if err != nil {
		s.internalError(w, r, "load alert", err)
		return db.GetAlertRow{}, false
	}
	return a, true
}

// handleCloseAlert closes an alert with the reason. The event behind it is not changed.
func (s *Server) handleCloseAlert(w http.ResponseWriter, r *http.Request, p *Principal) {
	a, ok := s.loadAlert(w, r)
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if n := len([]rune(in.Reason)); n < 3 || len(in.Reason) > 500 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.",
			map[string]string{"reason": "Say why the alert is closed, in 3 to 500 characters; the reason is kept in the history."})
		return
	}
	n, err := s.q.CloseAlert(r.Context(), db.CloseAlertParams{EventID: a.ID, ClosedBy: &p.User.ID, Reason: in.Reason})
	if err != nil {
		s.internalError(w, r, "close alert", err)
		return
	}
	if a.Closed || n == 0 {
		writeProblem(w, r, http.StatusConflict, "This alert is already closed.", nil)
		return
	}
	s.audit(r, s.q, p, "alert.close", "alert", a.ID.String(), "success", map[string]any{"type": a.Type, "summary": a.Summary, "reason": in.Reason})
	writeJSON(w, http.StatusOK, map[string]any{"id": a.ID, "closed": true})
}

// handleReopenAlert undoes a close.
func (s *Server) handleReopenAlert(w http.ResponseWriter, r *http.Request, p *Principal) {
	a, ok := s.loadAlert(w, r)
	if !ok {
		return
	}
	n, err := s.q.ReopenAlert(r.Context(), a.ID)
	if err != nil {
		s.internalError(w, r, "reopen alert", err)
		return
	}
	if n == 0 {
		writeProblem(w, r, http.StatusConflict, "This alert is not closed.", nil)
		return
	}
	s.audit(r, s.q, p, "alert.reopen", "alert", a.ID.String(), "success", map[string]any{"type": a.Type, "summary": a.Summary})
	writeJSON(w, http.StatusOK, map[string]any{"id": a.ID, "closed": false})
}
