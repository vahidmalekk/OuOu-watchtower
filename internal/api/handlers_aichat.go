package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/ai"
	"github.com/watchtower-easm/watchtower/internal/aichat"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// The assistant: a user asks questions about one project, or about all projects together, and an AI
// provider answers from a summary of the scan results. A conversation is visible to the user who started it only. The
// API stores the question with an empty answer; a worker asks the provider (the API has no internet
// access) and the page polls for the answer.

type aiMessageDTO struct {
	ID         uuid.UUID  `json:"id"`
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	State      string     `json:"state"` // DONE | PENDING | RUNNING | FAILED
	Error      string     `json:"error"`
	Provider   string     `json:"provider"`
	Model      string     `json:"model"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at"`
}

func toAIMessageDTO(m db.AiMessage) aiMessageDTO {
	return aiMessageDTO{ID: m.ID, Role: m.Role, Content: m.Content, State: m.State, Error: m.Error, Provider: m.Provider,
		Model: m.Model, CreatedAt: m.CreatedAt, FinishedAt: m.FinishedAt}
}

type aiConversationDTO struct {
	ID uuid.UUID `json:"id"`
	// ProjectID is null, and AllProjects true, for a conversation about every project.
	ProjectID   *uuid.UUID `json:"project_id"`
	AllProjects bool       `json:"all_projects"`
	ProjectName string     `json:"project_name"`
	Title       string     `json:"title"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// allProjects is what a client sends as project_id to talk about every project.
const allProjects = "all"

func toAIConversationDTO(id uuid.UUID, projectID *uuid.UUID, projectName, title string, created, updated time.Time) aiConversationDTO {
	return aiConversationDTO{ID: id, ProjectID: projectID, AllProjects: projectID == nil, ProjectName: projectName, Title: title,
		CreatedAt: created, UpdatedAt: updated}
}

// chatProvider tells who would answer a question now; reason is set when nobody can.
func (s *Server) chatProvider(ctx context.Context) (row db.AiProvider, d ai.Descriptor, reason string, err error) {
	rows, err := s.q.ListAIProviders(ctx)
	if err != nil {
		return row, d, "", err
	}
	row, d, perr := aichat.Pick(rows)
	switch {
	case errors.Is(perr, aichat.ErrNoProvider):
		reason = "No AI provider is enabled. An administrator can connect one on the AI Providers page."
	case errors.Is(perr, aichat.ErrNoDefault):
		reason = "Several AI providers are enabled and none is the default. An administrator can choose the default on the AI Providers page."
	}
	return row, d, reason, nil
}

// handleAIChatStatus tells the page whether the assistant can be used and who answers.
func (s *Server) handleAIChatStatus(w http.ResponseWriter, r *http.Request, _ *Principal) {
	row, d, reason, err := s.chatProvider(r.Context())
	if err != nil {
		s.internalError(w, r, "load ai providers", err)
		return
	}
	out := map[string]any{"available": reason == "", "reason": reason, "max_question": aichat.MaxQuestion,
		"questions_per_hour": aichat.MaxQuestionsPerHour, "provider": nil}
	if reason == "" {
		out["provider"] = map[string]any{"id": d.ID, "label": d.Label, "model": row.Model, "local": d.Local}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleListAIConversations(w http.ResponseWriter, r *http.Request, p *Principal) {
	rows, err := s.q.ListAIConversations(r.Context(), p.User.ID)
	if err != nil {
		s.internalError(w, r, "list ai conversations", err)
		return
	}
	items := make([]aiConversationDTO, 0, len(rows))
	for _, c := range rows {
		items = append(items, toAIConversationDTO(c.ID, c.ProjectID, c.ProjectName, c.Title, c.CreatedAt, c.UpdatedAt))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleCreateAIConversation(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in struct {
		ProjectID string `json:"project_id"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	// "all" starts a conversation about every project; anything else must be one project's ID.
	var projectRef *uuid.UUID
	projectName := ""
	if in.ProjectID != allProjects {
		projectID, err := uuid.Parse(in.ProjectID)
		if err != nil {
			writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{"project_id": "Choose a project, or all projects."})
			return
		}
		project, err := s.q.GetProject(ctx, projectID)
		if errors.Is(err, pgx.ErrNoRows) {
			writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{"project_id": "This project no longer exists."})
			return
		}
		if err != nil {
			s.internalError(w, r, "load project", err)
			return
		}
		projectRef, projectName = &projectID, project.Name
	}
	n, err := s.q.CountAIConversations(ctx, p.User.ID)
	if err != nil {
		s.internalError(w, r, "count ai conversations", err)
		return
	}
	if n >= aichat.MaxConversations {
		writeProblem(w, r, http.StatusConflict, "You have reached the number of conversations that can be kept. Delete one you no longer need.", nil)
		return
	}
	c, err := s.q.CreateAIConversation(ctx, db.CreateAIConversationParams{ID: uuid.Must(uuid.NewV7()), UserID: p.User.ID, ProjectID: projectRef})
	if err != nil {
		s.internalError(w, r, "create ai conversation", err)
		return
	}
	writeJSON(w, http.StatusCreated, toAIConversationDTO(c.ID, c.ProjectID, projectName, c.Title, c.CreatedAt, c.UpdatedAt))
}

// aiConversation loads the caller's own conversation; false means the response was written. Someone
// else's conversation is answered exactly like one that does not exist.
func (s *Server) aiConversation(w http.ResponseWriter, r *http.Request, p *Principal) (db.GetAIConversationRow, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such conversation.", nil)
		return db.GetAIConversationRow{}, false
	}
	c, err := s.q.GetAIConversation(r.Context(), db.GetAIConversationParams{ID: id, UserID: p.User.ID})
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such conversation.", nil)
		return c, false
	}
	if err != nil {
		s.internalError(w, r, "load ai conversation", err)
		return c, false
	}
	return c, true
}

func (s *Server) handleGetAIConversation(w http.ResponseWriter, r *http.Request, p *Principal) {
	c, ok := s.aiConversation(w, r, p)
	if !ok {
		return
	}
	msgs, err := s.q.ListAIMessages(r.Context(), c.ID)
	if err != nil {
		s.internalError(w, r, "list ai messages", err)
		return
	}
	out := make([]aiMessageDTO, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, toAIMessageDTO(m))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"conversation": toAIConversationDTO(c.ID, c.ProjectID, c.ProjectName, c.Title, c.CreatedAt, c.UpdatedAt),
		"messages":     out})
}

func (s *Server) handleDeleteAIConversation(w http.ResponseWriter, r *http.Request, p *Principal) {
	c, ok := s.aiConversation(w, r, p)
	if !ok {
		return
	}
	if _, err := s.q.DeleteAIConversation(r.Context(), db.DeleteAIConversationParams{ID: c.ID, UserID: p.User.ID}); err != nil {
		s.internalError(w, r, "delete ai conversation", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleAskAI stores a question and queues its answer.
func (s *Server) handleAskAI(w http.ResponseWriter, r *http.Request, p *Principal) {
	c, ok := s.aiConversation(w, r, p)
	if !ok {
		return
	}
	var in struct {
		Content string `json:"content"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	question := strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(in.Content, "\x00", ""), ""))
	switch n := utf8.RuneCountInString(question); {
	case n == 0:
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{"content": "Write a question."})
		return
	case n > aichat.MaxQuestion:
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{"content": "The question is too long. Keep it under 4,000 characters."})
		return
	}
	row, d, reason, err := s.chatProvider(ctx)
	if err != nil {
		s.internalError(w, r, "load ai providers", err)
		return
	}
	if reason != "" {
		writeProblem(w, r, http.StatusConflict, reason, nil)
		return
	}
	asked, err := s.q.CountAIQuestionsSince(ctx, db.CountAIQuestionsSinceParams{UserID: p.User.ID, Since: time.Now().Add(-time.Hour)})
	if err != nil {
		s.internalError(w, r, "count ai questions", err)
		return
	}
	if asked >= aichat.MaxQuestionsPerHour {
		writeProblem(w, r, http.StatusTooManyRequests, "You have asked the assistant 40 questions in the last hour, which is the limit. Try again later.", nil)
		return
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.internalError(w, r, "begin", err)
		return
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	q := s.q.WithTx(tx)
	// One answer at a time per conversation: lock it, then look for one still being written.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM ai_conversations WHERE id = $1 FOR UPDATE`, c.ID); err != nil {
		s.internalError(w, r, "lock ai conversation", err)
		return
	}
	waiting, err := q.CountAIWaiting(ctx, c.ID)
	if err != nil {
		s.internalError(w, r, "count waiting", err)
		return
	}
	if waiting > 0 {
		writeProblem(w, r, http.StatusConflict, "The assistant is still answering the previous question.", nil)
		return
	}
	total, err := q.CountAIMessages(ctx, c.ID)
	if err != nil {
		s.internalError(w, r, "count ai messages", err)
		return
	}
	if total >= aichat.MaxMessages {
		writeProblem(w, r, http.StatusConflict, "This conversation has become too long. Start a new one.", nil)
		return
	}
	now := time.Now()
	asked1, err := q.InsertAIMessage(ctx, db.InsertAIMessageParams{ID: uuid.Must(uuid.NewV7()), ConversationID: c.ID, Role: "user",
		Content: question, State: "DONE", CreatedAt: now})
	if err != nil {
		s.internalError(w, r, "store question", err)
		return
	}
	// A later timestamp keeps the answer after its question in every listing.
	answer, err := q.InsertAIMessage(ctx, db.InsertAIMessageParams{ID: uuid.Must(uuid.NewV7()), ConversationID: c.ID, Role: "assistant",
		State: "PENDING", Provider: d.ID, Model: row.Model, CreatedAt: now.Add(time.Millisecond)})
	if err != nil {
		s.internalError(w, r, "queue answer", err)
		return
	}
	if err := q.TouchAIConversation(ctx, db.TouchAIConversationParams{Title: aichat.Title(question), ID: c.ID}); err != nil {
		s.internalError(w, r, "touch ai conversation", err)
		return
	}
	// Who asked, about which project and through which provider; never the question itself.
	about := allProjects
	if c.ProjectID != nil {
		about = c.ProjectID.String()
	}
	s.audit(r, q, p, "ai.chat.ask", "ai_conversation", c.ID.String(), "success", map[string]any{"project_id": about,
		"provider": d.ID, "model": row.Model})
	if err := tx.Commit(ctx); err != nil {
		s.internalError(w, r, "commit", err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"question": toAIMessageDTO(asked1), "answer": toAIMessageDTO(answer)})
}
