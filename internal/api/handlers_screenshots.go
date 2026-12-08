package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// Screenshots: the picture a headless browser took of each host's web page.

// handleGetAssetScreenshot serves one host's picture. It is a JPEG produced by Watchtower's own
// screenshot service, never a file fetched from a scanned host; it is still served with headers that
// keep a browser from treating it as anything but an image.
func (s *Server) handleGetAssetScreenshot(w http.ResponseWriter, r *http.Request, _ *Principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such asset.", nil)
		return
	}
	shot, err := s.q.GetScreenshot(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "There is no screenshot of this host.", nil)
		return
	}
	if err != nil {
		s.internalError(w, r, "load screenshot", err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "image/jpeg")
	h.Set("Content-Length", strconv.Itoa(len(shot.Image)))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", "inline; filename=\"screenshot.jpg\"")
	h.Set("Cache-Control", "private, max-age=60")
	if shot.TakenAt != nil {
		h.Set("Last-Modified", shot.TakenAt.UTC().Format(http.TimeFormat))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(shot.Image)
}

type screenshotDTO struct {
	AssetID     uuid.UUID  `json:"asset_id"`
	Host        string     `json:"host"`
	Status      string     `json:"status"`
	ProjectID   uuid.UUID  `json:"project_id"`
	ProjectName string     `json:"project_name"`
	URL         string     `json:"url"`
	TakenAt     *time.Time `json:"taken_at"`
	Bytes       int32      `json:"bytes"`
	HTTPStatus  int32      `json:"http_status"`
	HTTPTitle   string     `json:"http_title"`
}

// handleListScreenshots lists the hosts that have a picture, newest first.
func (s *Server) handleListScreenshots(w http.ResponseWriter, r *http.Request, _ *Principal) {
	q := r.URL.Query()
	var project *uuid.UUID
	if v := q.Get("project_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			writeProblem(w, r, http.StatusUnprocessableEntity, "Check the filter.", map[string]string{"project_id": "Not a project ID."})
			return
		}
		project = &id
	}
	var search *string
	if v := strings.TrimSpace(q.Get("search")); v != "" {
		if len(v) > 200 {
			v = v[:200]
		}
		// The text is matched literally: LIKE's own wildcards are escaped.
		v = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(v)
		search = &v
	}
	limit, offset := 60, 0
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n >= 1 && n <= 200 {
		limit = n
	}
	if n, err := strconv.Atoi(q.Get("offset")); err == nil && n >= 0 && n <= 100000 {
		offset = n
	}
	ctx := r.Context()
	rows, err := s.q.ListScreenshots(ctx, db.ListScreenshotsParams{ProjectID: project, Search: search, RowLimit: int32(limit), RowOffset: int32(offset)})
	if err != nil {
		s.internalError(w, r, "list screenshots", err)
		return
	}
	total, err := s.q.CountScreenshots(ctx, db.CountScreenshotsParams{ProjectID: project, Search: search})
	if err != nil {
		s.internalError(w, r, "count screenshots", err)
		return
	}
	items := make([]screenshotDTO, 0, len(rows))
	for _, x := range rows {
		items = append(items, screenshotDTO{AssetID: x.ID, Host: x.Value, Status: x.Status, ProjectID: x.ProjectID, ProjectName: x.ProjectName,
			URL: x.Url, TakenAt: x.TakenAt, Bytes: x.Bytes, HTTPStatus: x.HttpStatus, HTTPTitle: x.HttpTitle})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "limit": limit, "offset": offset})
}
