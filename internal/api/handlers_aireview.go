package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/aichat"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// AI reviews: an AI provider's opinion on one finding, or its reading of one host's Nmap service
// scan. An opinion is a note beside the scanner's result and changes nothing. Anyone who can see
// the finding can read it; operators ask for it. Connecting an AI provider is optional: without
// one the endpoints say "not available" and the pages simply do not offer the check.

type aiReviewDTO struct {
	Kind        string     `json:"kind"`
	SubjectID   uuid.UUID  `json:"subject_id"`
	State       string     `json:"state"` // PENDING | RUNNING | DONE | FAILED
	Verdict     string     `json:"verdict"`
	Content     string     `json:"content"`
	Error       string     `json:"error"`
	Provider    string     `json:"provider"`
	Model       string     `json:"model"`
	RequestedAt time.Time  `json:"requested_at"`
	FinishedAt  *time.Time `json:"finished_at"`
}

func toAIReviewDTO(r db.AiReview) aiReviewDTO {
	out := aiReviewDTO{Kind: r.Kind, State: r.State, Verdict: r.Verdict, Content: r.Content, Error: r.Error, Provider: r.Provider,
		Model: r.Model, RequestedAt: r.RequestedAt, FinishedAt: r.FinishedAt}
	if r.VulnerabilityID != nil {
		out.SubjectID = *r.VulnerabilityID
	} else if r.AssetID != nil {
		out.SubjectID = *r.AssetID
	}
	return out
}

// handleListAIReviews tells the pages which subjects have an opinion (for badges) and whether a new
// one can be asked for.
func (s *Server) handleListAIReviews(w http.ResponseWriter, r *http.Request, _ *Principal) {
	ctx := r.Context()
	_, _, reason, err := s.chatProvider(ctx)
	if err != nil {
		s.internalError(w, r, "load ai providers", err)
		return
	}
	rows, err := s.q.ListAIReviews(ctx)
	if err != nil {
		s.internalError(w, r, "list ai reviews", err)
		return
	}
	type item struct {
		Kind      string    `json:"kind"`
		SubjectID uuid.UUID `json:"subject_id"`
		State     string    `json:"state"`
		Verdict   string    `json:"verdict"`
	}
	items := make([]item, 0, len(rows))
	for _, x := range rows {
		items = append(items, item{x.Kind, x.SubjectID, x.State, x.Verdict})
	}
	writeJSON(w, http.StatusOK, map[string]any{"available": reason == "", "items": items})
}

// aiReviewSubject resolves {kind} and {id} to the project the subject belongs to; false means the
// response was written.
func (s *Server) aiReviewSubject(w http.ResponseWriter, r *http.Request) (kind string, id, projectID uuid.UUID, ok bool) {
	ctx := r.Context()
	kind = r.PathValue("kind")
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil || (kind != aichat.KindFinding && kind != aichat.KindServices) {
		writeProblem(w, r, http.StatusNotFound, "Nothing to check here.", nil)
		return kind, id, projectID, false
	}
	if kind == aichat.KindFinding {
		v, err := s.q.GetVulnerability(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			writeProblem(w, r, http.StatusNotFound, "No such vulnerability.", nil)
			return kind, id, projectID, false
		}
		if err != nil {
			s.internalError(w, r, "load vulnerability", err)
			return kind, id, projectID, false
		}
		return kind, id, v.ProjectID, true
	}
	a, err := s.q.GetAsset(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such asset.", nil)
		return kind, id, projectID, false
	}
	if err != nil {
		s.internalError(w, r, "load asset", err)
		return kind, id, projectID, false
	}
	return kind, id, a.ProjectID, true
}

func (s *Server) loadAIReview(ctx context.Context, kind string, id uuid.UUID) (db.AiReview, error) {
	if kind == aichat.KindFinding {
		return s.q.GetFindingReview(ctx, &id)
	}
	return s.q.GetServicesReview(ctx, &id)
}

func (s *Server) handleGetAIReview(w http.ResponseWriter, r *http.Request, _ *Principal) {
	kind, id, _, ok := s.aiReviewSubject(w, r)
	if !ok {
		return
	}
	rev, err := s.loadAIReview(r.Context(), kind, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No AI check has been run for this yet.", nil)
		return
	}
	if err != nil {
		s.internalError(w, r, "load ai review", err)
		return
	}
	writeJSON(w, http.StatusOK, toAIReviewDTO(rev))
}

// handleRequestAIReview queues an opinion for a worker to write; asking again replaces the earlier one.
func (s *Server) handleRequestAIReview(w http.ResponseWriter, r *http.Request, p *Principal) {
	kind, id, projectID, ok := s.aiReviewSubject(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	row, d, reason, err := s.chatProvider(ctx)
	if err != nil {
		s.internalError(w, r, "load ai providers", err)
		return
	}
	if reason != "" {
		writeProblem(w, r, http.StatusConflict, reason, nil)
		return
	}
	if kind == aichat.KindServices {
		hp, err := s.q.GetHostProfile(ctx, id)
		var svc []json.RawMessage
		if err == nil {
			_ = json.Unmarshal(hp.PortServices, &svc)
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			s.internalError(w, r, "load host profile", err)
			return
		}
		if len(svc) == 0 {
			writeProblem(w, r, http.StatusConflict, "The service scan (Nmap) has no results for this host yet.", nil)
			return
		}
	}
	if prev, err := s.loadAIReview(ctx, kind, id); err == nil {
		switch {
		case prev.State == "PENDING" || prev.State == "RUNNING":
			writeProblem(w, r, http.StatusConflict, "An AI check of this is already running.", nil)
			return
		case time.Since(prev.RequestedAt) < aichat.ReviewCooldown:
			writeProblem(w, r, http.StatusTooManyRequests, "This was checked a moment ago. Wait half a minute before checking it again.", nil)
			return
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		s.internalError(w, r, "load ai review", err)
		return
	}
	asked, err := s.q.CountAIReviewsSince(ctx, db.CountAIReviewsSinceParams{UserID: &p.User.ID, Since: time.Now().Add(-time.Hour)})
	if err != nil {
		s.internalError(w, r, "count ai reviews", err)
		return
	}
	if asked >= aichat.MaxReviewsPerHour {
		writeProblem(w, r, http.StatusTooManyRequests, "You have asked for 60 AI checks in the last hour, which is the limit. Try again later.", nil)
		return
	}
	var rev db.AiReview
	if kind == aichat.KindFinding {
		rev, err = s.q.RequestFindingReview(ctx, db.RequestFindingReviewParams{ID: uuid.Must(uuid.NewV7()), ProjectID: projectID,
			VulnerabilityID: &id, Provider: d.ID, Model: row.Model, RequestedBy: &p.User.ID})
	} else {
		rev, err = s.q.RequestServicesReview(ctx, db.RequestServicesReviewParams{ID: uuid.Must(uuid.NewV7()), ProjectID: projectID,
			AssetID: &id, Provider: d.ID, Model: row.Model, RequestedBy: &p.User.ID})
	}
	if errors.Is(err, pgx.ErrNoRows) { // someone else asked in the same moment
		writeProblem(w, r, http.StatusConflict, "An AI check of this is already running.", nil)
		return
	}
	if err != nil {
		s.internalError(w, r, "queue ai review", err)
		return
	}
	s.audit(r, s.q, p, "ai.review.request", "ai_review", id.String(), "success", map[string]any{"kind": kind, "project_id": projectID.String(),
		"provider": d.ID, "model": row.Model})
	writeJSON(w, http.StatusAccepted, toAIReviewDTO(rev))
}
