package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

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
}

type alertCountDTO struct {
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	LastDay  int32  `json:"last_day"`
	LastWeek int32  `json:"last_week"`
	Total    int32  `json:"total"`
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request, _ *Principal) {
	kinds := make([]string, 0, len(notify.AlertKinds))
	allTypes := make([]string, 0, len(notify.AlertKinds))
	kindOf := map[string]string{}
	typeOf := map[string]string{}
	for _, k := range notify.AlertKinds {
		kinds = append(kinds, k.Kind)
		allTypes = append(allTypes, k.Type)
		kindOf[k.Type], typeOf[k.Kind] = k.Kind, k.Type
	}
	project, ok1 := queryUUID(r, "project_id")
	before, ok2 := queryUUID(r, "before")
	kind, ok3 := queryEnum(r, "kind", kinds...)
	limit, ok4 := queryLimit(r, 50, 200)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		badQuery(w, r)
		return
	}
	types := allTypes
	if kind != nil {
		types = []string{typeOf[*kind]}
	}
	ctx := r.Context()
	rows, err := s.q.ListAlerts(ctx, db.ListAlertsParams{Types: types, ProjectID: project, Before: before, RowLimit: int32(limit + 1)})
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
			OccurredAt: e.OccurredAt, Summary: e.Summary, Previous: rawOrEmpty(e.Previous), Current: rawOrEmpty(e.Current)})
	}
	// The counts ignore the kind filter, so the page can show every kind's number next to its button.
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
	for _, k := range notify.AlertKinds {
		c := byType[k.Type]
		counts = append(counts, alertCountDTO{Kind: k.Kind, Title: k.Title, LastDay: c.LastDay, LastWeek: c.LastWeek, Total: c.Total})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next_cursor": next, "counts": counts})
}
