package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/auth"
	"github.com/watchtower-easm/watchtower/internal/migrate"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request, _ *Principal) {
	rows, err := s.q.ListUsers(r.Context())
	if err != nil {
		s.internalError(w, r, "list users", err)
		return
	}
	out := make([]userDTO, 0, len(rows))
	for _, u := range rows {
		out = append(out, toUserDTO(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in struct {
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
		Password    string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	fields := map[string]string{}
	email, ok := normalizeEmail(in.Email)
	if !ok {
		fields["email"] = "Enter a valid e-mail address."
	}
	if !validDisplayName(in.DisplayName) {
		fields["display_name"] = "Enter a name of 1 to 100 characters."
	}
	if !auth.ValidRole(in.Role) {
		fields["role"] = "Choose viewer, operator or admin."
	}
	if err := auth.ValidatePassword(in.Password, s.cfg.Auth.PasswordMinLength, email, in.DisplayName); err != nil {
		fields["password"] = upperFirst(err.Error()) + "."
	}
	if len(fields) > 0 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", fields)
		return
	}
	hash, err := s.hasher.Hash(ctx, in.Password)
	if err != nil {
		s.internalError(w, r, "hash password", err)
		return
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.internalError(w, r, "begin", err)
		return
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	q := s.q.WithTx(tx)
	u, err := q.CreateUser(ctx, db.CreateUserParams{ID: uuid.Must(uuid.NewV7()), Email: email, DisplayName: in.DisplayName,
		PasswordHash: hash, Role: in.Role})
	if err != nil {
		if isUniqueViolation(err) {
			writeProblem(w, r, http.StatusConflict, "A user with this e-mail address already exists.", map[string]string{"email": "This e-mail address is already in use."})
			return
		}
		s.internalError(w, r, "create user", err)
		return
	}
	s.audit(r, q, p, "user.create", "user", u.ID.String(), "success", map[string]any{"email": u.Email, "role": u.Role})
	if err := tx.Commit(ctx); err != nil {
		s.internalError(w, r, "commit", err)
		return
	}
	writeJSON(w, http.StatusCreated, toUserDTO(u))
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request, p *Principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such user.", nil)
		return
	}
	var in struct {
		DisplayName *string `json:"display_name"`
		Role        *string `json:"role"`
		Status      *string `json:"status"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	fields := map[string]string{}
	if in.DisplayName != nil && !validDisplayName(*in.DisplayName) {
		fields["display_name"] = "Enter a name of 1 to 100 characters."
	}
	if in.Role != nil && !auth.ValidRole(*in.Role) {
		fields["role"] = "Choose viewer, operator or admin."
	}
	if in.Status != nil && *in.Status != "active" && *in.Status != "disabled" {
		fields["status"] = "Choose active or disabled."
	}
	if len(fields) > 0 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", fields)
		return
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.internalError(w, r, "begin", err)
		return
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	q := s.q.WithTx(tx)
	// Serialise administrator changes so two requests cannot each remove "the other" last admin.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", setupLockID); err != nil {
		s.internalError(w, r, "lock", err)
		return
	}
	u, err := q.GetUserForUpdate(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such user.", nil)
		return
	}
	if err != nil {
		s.internalError(w, r, "load user", err)
		return
	}
	before := map[string]any{"display_name": u.DisplayName, "role": u.Role, "status": u.Status}
	name, role, status := u.DisplayName, u.Role, u.Status
	if in.DisplayName != nil {
		name = *in.DisplayName
	}
	if in.Role != nil {
		role = *in.Role
	}
	if in.Status != nil {
		status = *in.Status
	}
	wasActiveAdmin := u.Role == auth.RoleAdmin && u.Status == "active"
	staysActiveAdmin := role == auth.RoleAdmin && status == "active"
	if wasActiveAdmin && !staysActiveAdmin {
		if id == p.User.ID {
			writeProblem(w, r, http.StatusConflict, "You cannot remove your own administrator access.", nil)
			return
		}
		n, err := q.CountActiveAdmins(ctx)
		if err != nil {
			s.internalError(w, r, "count admins", err)
			return
		}
		if n <= 1 {
			writeProblem(w, r, http.StatusConflict, "At least one active administrator must remain.", nil)
			return
		}
	}
	updated, err := q.UpdateUser(ctx, db.UpdateUserParams{ID: id, DisplayName: name, Role: role, Status: status})
	if err != nil {
		s.internalError(w, r, "update user", err)
		return
	}
	if status == "disabled" && u.Status != "disabled" {
		if err := q.RevokeOtherUserSessions(ctx, db.RevokeOtherUserSessionsParams{UserID: id, KeepID: uuid.Nil}); err != nil {
			s.internalError(w, r, "revoke sessions", err)
			return
		}
		if err := q.RevokeUserAPITokens(ctx, id); err != nil {
			s.internalError(w, r, "revoke tokens", err)
			return
		}
	}
	s.audit(r, q, p, "user.update", "user", id.String(), "success", map[string]any{
		"before": before, "after": map[string]any{"display_name": name, "role": role, "status": status}})
	if err := tx.Commit(ctx); err != nil {
		s.internalError(w, r, "commit", err)
		return
	}
	writeJSON(w, http.StatusOK, toUserDTO(updated))
}

type auditDTO struct {
	ID            uuid.UUID       `json:"id"`
	At            time.Time       `json:"at"`
	ActorUserID   *uuid.UUID      `json:"actor_user_id"`
	ActorType     string          `json:"actor_type"`
	ActorLabel    string          `json:"actor_label"`
	Action        string          `json:"action"`
	ObjectType    string          `json:"object_type"`
	ObjectID      string          `json:"object_id"`
	Outcome       string          `json:"outcome"`
	IP            string          `json:"ip"`
	CorrelationID string          `json:"correlation_id"`
	Details       json.RawMessage `json:"details"`
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request, _ *Principal) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeProblem(w, r, http.StatusBadRequest, "limit must be between 1 and 200.", nil)
			return
		}
		limit = n
	}
	var before *uuid.UUID
	if v := r.URL.Query().Get("before"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			writeProblem(w, r, http.StatusBadRequest, "before must be a cursor returned by a previous page.", nil)
			return
		}
		before = &id
	}
	offset, ok := queryOffset(r)
	if !ok {
		writeProblem(w, r, http.StatusBadRequest, "offset must be a number from 0 to 1000000.", nil)
		return
	}
	rows, err := s.q.ListAuditLogs(r.Context(), db.ListAuditLogsParams{Before: before, RowLimit: int32(limit + 1), RowOffset: offset})
	if err != nil {
		s.internalError(w, r, "list audit logs", err)
		return
	}
	total, err := s.q.CountAuditLogs(r.Context())
	if err != nil {
		s.internalError(w, r, "count audit logs", err)
		return
	}
	var next *uuid.UUID
	if len(rows) > limit {
		rows = rows[:limit]
		next = &rows[limit-1].ID
	}
	out := make([]auditDTO, 0, len(rows))
	for _, a := range rows {
		out = append(out, auditDTO{ID: a.ID, At: a.At, ActorUserID: a.ActorUserID, ActorType: a.ActorType, ActorLabel: a.ActorLabel,
			Action: a.Action, ObjectType: a.ObjectType, ObjectID: a.ObjectID, Outcome: a.Outcome, IP: a.Ip,
			CorrelationID: a.CorrelationID, Details: json.RawMessage(a.Details)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "next_cursor": next, "total": total})
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ready reports whether the database answers and the schema matches this binary.
func (s *Server) ready(ctx context.Context) (dbOK bool, latency time.Duration, current int64) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	v, err := migrate.Current(ctx, s.pool)
	return err == nil, time.Since(start), v
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ok, _, v := s.ready(r.Context())
	if !ok || v != s.expectedVersion {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not ready"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

type componentDTO struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"` // ok | degraded | down | not_implemented
	Detail string `json:"detail"`
}

func (s *Server) handleSystemStatus(w http.ResponseWriter, r *http.Request, _ *Principal) {
	ctx := r.Context()
	dbOK, latency, current := s.ready(ctx)
	st := s.pool.Stat()
	components := []componentDTO{{ID: "api", Name: "API", Status: "ok", Detail: "Serving requests"}}
	switch {
	case !dbOK:
		components = append(components, componentDTO{ID: "database", Name: "Database", Status: "down", Detail: "PostgreSQL is not answering"})
	case current != s.expectedVersion:
		components = append(components, componentDTO{ID: "database", Name: "Database", Status: "degraded",
			Detail: "Schema version " + strconv.FormatInt(current, 10) + ", expected " + strconv.FormatInt(s.expectedVersion, 10)})
	default:
		components = append(components, componentDTO{ID: "database", Name: "Database", Status: "ok",
			Detail: "Schema version " + strconv.FormatInt(current, 10) + ", answered in " + strconv.FormatInt(latency.Milliseconds(), 10) + " ms"})
	}
	// Scheduler: alive if this process completed a scheduling pass recently.
	switch {
	case s.sched == nil || !s.cfg.Scheduler.Enabled:
		components = append(components, componentDTO{ID: "scheduler", Name: "Scheduler", Status: "down", Detail: "Disabled in this API process"})
	case time.Since(s.sched.LastTick()) > 4*s.cfg.Scheduler.Interval+5*time.Second:
		components = append(components, componentDTO{ID: "scheduler", Name: "Scheduler", Status: "down", Detail: "No scheduling pass has completed recently"})
	default:
		components = append(components, componentDTO{ID: "scheduler", Name: "Scheduler", Status: "ok",
			Detail: "Last pass " + strconv.FormatInt(int64(time.Since(s.sched.LastTick()).Seconds()), 10) + " s ago"})
	}
	if alive, slots, used, err := s.workerHealth(r); err != nil {
		components = append(components, componentDTO{ID: "workers", Name: "Workers", Status: "down", Detail: "Worker state could not be read"})
	} else if alive == 0 {
		components = append(components, componentDTO{ID: "workers", Name: "Workers", Status: "down", Detail: "No worker is running: scans wait in the queue"})
	} else {
		components = append(components, componentDTO{ID: "workers", Name: "Workers", Status: "ok",
			Detail: strconv.Itoa(alive) + " running, " + strconv.FormatInt(int64(used), 10) + " of " + strconv.FormatInt(int64(slots), 10) + " scan slots in use"})
	}
	var users int64
	if dbOK {
		users, _ = s.q.CountUsers(ctx)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version": s.build.Version, "commit": s.build.Commit, "go_version": runtime.Version(),
		"started_at": s.started, "uptime_seconds": int64(time.Since(s.started).Seconds()), "server_time": time.Now().UTC(),
		"components": components,
		"database": map[string]any{"ok": dbOK, "latency_ms": latency.Milliseconds(), "schema_version": current,
			"expected_schema_version": s.expectedVersion,
			"pool":                    map[string]any{"in_use": st.AcquiredConns(), "open": st.TotalConns(), "max": st.MaxConns()}},
		"counts": map[string]any{"users": users},
		// Resource use of the machine this API process runs on, read from the kernel (never estimated).
		"host": s.host.Snapshot(),
	})
}
