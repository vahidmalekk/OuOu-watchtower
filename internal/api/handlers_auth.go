package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/watchtower-easm/watchtower/internal/auth"
	"github.com/watchtower-easm/watchtower/internal/obs"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// setupLockID serialises first-run setup so two concurrent requests cannot both create an admin.
const setupLockID int64 = 0x7774736574757031

type userDTO struct {
	ID          uuid.UUID  `json:"id"`
	Email       string     `json:"email"`
	DisplayName string     `json:"display_name"`
	Role        string     `json:"role"`
	Status      string     `json:"status"`
	LastLoginAt *time.Time `json:"last_login_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

func toUserDTO(u db.User) userDTO {
	return userDTO{ID: u.ID, Email: u.Email, DisplayName: u.DisplayName, Role: u.Role, Status: u.Status,
		LastLoginAt: u.LastLoginAt, CreatedAt: u.CreatedAt}
}

type sessionDTO struct {
	User      userDTO    `json:"user"`
	Via       string     `json:"via"`
	CSRFToken string     `json:"csrf_token,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

func normalizeEmail(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 254 || raw == "" {
		return "", false
	}
	a, err := mail.ParseAddress(raw)
	if err != nil || a.Address != raw || !strings.Contains(raw[strings.LastIndexByte(raw, '@')+1:], ".") {
		return "", false
	}
	return strings.ToLower(raw), true
}

func validDisplayName(s string) bool {
	if !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	n := utf8.RuneCountInString(s)
	if n < 1 || n > 100 {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func isUniqueViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	n, err := s.q.CountUsers(r.Context())
	if err != nil {
		s.internalError(w, r, "count users", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"setup_required": n == 0})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SetupToken  string `json:"setup_token"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	n, err := s.q.CountUsers(ctx)
	if err != nil {
		s.internalError(w, r, "count users", err)
		return
	}
	if n > 0 {
		writeProblem(w, r, http.StatusConflict, "Setup has already been completed.", nil)
		return
	}
	want, err := s.setupToken()
	if err != nil || want == "" {
		obs.Logger(ctx, s.log).Error("setup token is not available", "configured_file", s.cfg.Auth.SetupTokenFile)
		writeProblem(w, r, http.StatusServiceUnavailable, "The setup code is not available on the server. Check the deployment's secrets.", nil)
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(in.SetupToken)), []byte(want)) != 1 {
		s.authEvent("setup", "failure")
		s.audit(r, s.q, nil, "setup.attempt", "", "", "denied", map[string]any{"reason": "invalid setup token"})
		writeProblem(w, r, http.StatusForbidden, "The setup code is not valid.", map[string]string{"setup_token": "Setup code is not valid."})
		return
	}
	fields := map[string]string{}
	email, ok := normalizeEmail(in.Email)
	if !ok {
		fields["email"] = "Enter a valid e-mail address."
	}
	if !validDisplayName(in.DisplayName) {
		fields["display_name"] = "Enter a name of 1 to 100 characters."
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
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", setupLockID); err != nil {
		s.internalError(w, r, "setup lock", err)
		return
	}
	q := s.q.WithTx(tx)
	if n, err := q.CountUsers(ctx); err != nil {
		s.internalError(w, r, "count users", err)
		return
	} else if n > 0 {
		writeProblem(w, r, http.StatusConflict, "Setup has already been completed.", nil)
		return
	}
	u, err := q.CreateUser(ctx, db.CreateUserParams{ID: uuid.Must(uuid.NewV7()), Email: email, DisplayName: in.DisplayName,
		PasswordHash: hash, Role: auth.RoleAdmin})
	if err != nil {
		s.internalError(w, r, "create admin", err)
		return
	}
	s.audit(r, q, &Principal{User: u, Via: "session"}, "setup.completed", "user", u.ID.String(), "success", nil)
	if err := tx.Commit(ctx); err != nil {
		s.internalError(w, r, "commit", err)
		return
	}
	s.authEvent("setup", "success")
	obs.Logger(ctx, s.log).Info("first-run setup completed", "user_id", u.ID.String())
	writeJSON(w, http.StatusCreated, toUserDTO(u))
}

const loginFailedMessage = "Invalid e-mail or password, or the account is temporarily locked."

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	fail := func(u *db.User, reason string) {
		s.authEvent("login", "failure")
		var p *Principal
		if u != nil {
			p = &Principal{User: *u, Via: "session"}
		}
		s.audit(r, s.q, p, "auth.login", "", "", "failure", map[string]any{"reason": reason})
		writeProblem(w, r, http.StatusUnauthorized, loginFailedMessage, nil)
	}
	email, ok := normalizeEmail(in.Email)
	if !ok || in.Password == "" {
		s.hasher.VerifyDummy(ctx, in.Password)
		fail(nil, "malformed credentials")
		return
	}
	u, err := s.q.GetUserByEmail(ctx, email)
	if errors.Is(err, pgx.ErrNoRows) {
		s.hasher.VerifyDummy(ctx, in.Password)
		fail(nil, "unknown account")
		return
	}
	if err != nil {
		s.internalError(w, r, "load user", err)
		return
	}
	if u.Status != "active" {
		s.hasher.VerifyDummy(ctx, in.Password)
		fail(&u, "account disabled")
		return
	}
	if u.LockedUntil != nil && u.LockedUntil.After(time.Now()) {
		s.hasher.VerifyDummy(ctx, in.Password)
		fail(&u, "account locked")
		return
	}
	match, err := s.hasher.Verify(ctx, in.Password, u.PasswordHash)
	if err != nil {
		s.internalError(w, r, "verify password", err)
		return
	}
	if !match {
		n, err := s.q.RecordLoginFailure(ctx, u.ID)
		if err != nil {
			s.internalError(w, r, "record failure", err)
			return
		}
		if int(n) >= s.cfg.Auth.LockoutThreshold {
			lock := s.cfg.Auth.LockoutBase << min(int(n)-s.cfg.Auth.LockoutThreshold, 10)
			if lock > s.cfg.Auth.LockoutMax || lock <= 0 {
				lock = s.cfg.Auth.LockoutMax
			}
			until := time.Now().Add(lock)
			if err := s.q.SetUserLock(ctx, db.SetUserLockParams{LockedUntil: until, ID: u.ID}); err != nil {
				s.internalError(w, r, "lock account", err)
				return
			}
		}
		fail(&u, "wrong password")
		return
	}
	token, hash, err := auth.NewOpaqueToken("", 32)
	if err != nil {
		s.internalError(w, r, "session token", err)
		return
	}
	csrf, err := auth.RandomHex(32)
	if err != nil {
		s.internalError(w, r, "csrf token", err)
		return
	}
	now := time.Now()
	absolute := now.Add(s.cfg.Auth.SessionAbsoluteTimeout)
	idle := now.Add(s.cfg.Auth.SessionIdleTimeout)
	ua := r.UserAgent()
	if len(ua) > 300 {
		ua = ua[:300]
	}
	sid := uuid.Must(uuid.NewV7())
	if err := s.q.CreateSession(ctx, db.CreateSessionParams{ID: sid, UserID: u.ID, TokenHash: hash, CsrfToken: csrf,
		IdleExpiresAt: idle, AbsoluteExpiresAt: absolute, Ip: clientIP(ctx), UserAgent: strings.ToValidUTF8(ua, "")}); err != nil {
		s.internalError(w, r, "create session", err)
		return
	}
	if err := s.q.RecordLoginSuccess(ctx, u.ID); err != nil {
		s.internalError(w, r, "record login", err)
		return
	}
	http.SetCookie(w, s.sessionCookie(r, token, int(s.cfg.Auth.SessionAbsoluteTimeout/time.Second)))
	p := &Principal{User: u, Via: "session", SessionID: sid, CSRF: csrf, Expires: idle}
	s.audit(r, s.q, p, "auth.login", "session", sid.String(), "success", nil)
	s.authEvent("login", "success")
	writeJSON(w, http.StatusOK, sessionDTO{User: toUserDTO(u), Via: "session", CSRFToken: csrf, ExpiresAt: &idle})
}

// sessionCookie is marked Secure when the public URL is https, or when this request reached the
// frontend over HTTPS, so that a session started over HTTPS is never sent over plain HTTP.
func (s *Server) sessionCookie(r *http.Request, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: s.cfg.Auth.CookieName, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true,
		Secure: s.secureCookies || s.viaHTTPS(r), SameSite: http.SameSiteStrictMode}
}

// viaHTTPS reports whether the browser's connection was HTTPS, as the frontend proxy says. The
// header is believed only from a trusted proxy, like X-Real-IP.
func (s *Server) viaHTTPS(r *http.Request) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	remote = remote.Unmap()
	for _, p := range s.trusted {
		if p.Contains(remote) {
			return true
		}
	}
	return false
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, p *Principal) {
	if p.Via != "session" {
		writeProblem(w, r, http.StatusBadRequest, "API tokens have no session to end; revoke the token instead.", nil)
		return
	}
	if err := s.q.RevokeSession(r.Context(), p.SessionID); err != nil {
		s.internalError(w, r, "revoke session", err)
		return
	}
	http.SetCookie(w, s.sessionCookie(r, "", -1))
	s.audit(r, s.q, p, "auth.logout", "session", p.SessionID.String(), "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, p *Principal) {
	out := sessionDTO{User: toUserDTO(p.User), Via: p.Via}
	if p.Via == "session" {
		out.CSRFToken = p.CSRF
		out.ExpiresAt = &p.Expires
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	if p.Via != "session" {
		writeProblem(w, r, http.StatusForbidden, "Passwords can only be changed from an interactive session.", nil)
		return
	}
	if !s.authLimiter.Allow("pw:" + p.User.ID.String()) {
		s.tooMany(w, r)
		return
	}
	ok, err := s.hasher.Verify(ctx, in.CurrentPassword, p.User.PasswordHash)
	if err != nil {
		s.internalError(w, r, "verify password", err)
		return
	}
	if !ok {
		s.audit(r, s.q, p, "auth.password_change", "user", p.User.ID.String(), "failure", map[string]any{"reason": "wrong current password"})
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{"current_password": "Current password is not correct."})
		return
	}
	if err := auth.ValidatePassword(in.NewPassword, s.cfg.Auth.PasswordMinLength, p.User.Email, p.User.DisplayName); err != nil {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{"new_password": upperFirst(err.Error()) + "."})
		return
	}
	if in.NewPassword == in.CurrentPassword {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{"new_password": "New password must differ from the current one."})
		return
	}
	hash, err := s.hasher.Hash(ctx, in.NewPassword)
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
	if err := q.UpdateUserPassword(ctx, db.UpdateUserPasswordParams{ID: p.User.ID, PasswordHash: hash}); err != nil {
		s.internalError(w, r, "update password", err)
		return
	}
	if err := q.RevokeOtherUserSessions(ctx, db.RevokeOtherUserSessionsParams{UserID: p.User.ID, KeepID: p.SessionID}); err != nil {
		s.internalError(w, r, "revoke sessions", err)
		return
	}
	s.audit(r, q, p, "auth.password_change", "user", p.User.ID.String(), "success", nil)
	if err := tx.Commit(ctx); err != nil {
		s.internalError(w, r, "commit", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type tokenDTO struct {
	ID         uuid.UUID  `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	Token      string     `json:"token,omitempty"`
}

func toTokenDTO(t db.ApiToken) tokenDTO {
	return tokenDTO{ID: t.ID, Name: t.Name, Prefix: t.Prefix, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt}
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request, p *Principal) {
	rows, err := s.q.ListAPITokensByUser(r.Context(), p.User.ID)
	if err != nil {
		s.internalError(w, r, "list tokens", err)
		return
	}
	out := make([]tokenDTO, 0, len(rows))
	for _, t := range rows {
		out = append(out, toTokenDTO(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in struct {
		Name          string `json:"name"`
		ExpiresInDays *int   `json:"expires_in_days"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	if p.Via != "session" {
		writeProblem(w, r, http.StatusForbidden, "API tokens can only be created from an interactive session.", nil)
		return
	}
	fields := map[string]string{}
	if !validDisplayName(in.Name) || utf8.RuneCountInString(in.Name) > 60 {
		fields["name"] = "Enter a name of 1 to 60 characters."
	}
	var expires *time.Time
	if in.ExpiresInDays != nil {
		if *in.ExpiresInDays < 1 || *in.ExpiresInDays > 366 {
			fields["expires_in_days"] = "Expiry must be between 1 and 366 days."
		} else {
			t := time.Now().Add(time.Duration(*in.ExpiresInDays) * 24 * time.Hour)
			expires = &t
		}
	}
	if len(fields) > 0 {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", fields)
		return
	}
	if n, err := s.q.CountAPITokensByUser(ctx, p.User.ID); err != nil {
		s.internalError(w, r, "count tokens", err)
		return
	} else if int(n) >= s.cfg.Auth.MaxAPITokensPerUser {
		writeProblem(w, r, http.StatusConflict, "Token limit reached. Revoke a token before creating another.", nil)
		return
	}
	plain, hash, err := auth.NewOpaqueToken(auth.APITokenPrefix, 32)
	if err != nil {
		s.internalError(w, r, "generate token", err)
		return
	}
	t, err := s.q.CreateAPIToken(ctx, db.CreateAPITokenParams{ID: uuid.Must(uuid.NewV7()), UserID: p.User.ID, Name: in.Name,
		Prefix: plain[:10], TokenHash: hash, ExpiresAt: expires})
	if err != nil {
		s.internalError(w, r, "create token", err)
		return
	}
	s.audit(r, s.q, p, "auth.token_create", "api_token", t.ID.String(), "success", map[string]any{"name": t.Name})
	out := toTokenDTO(t)
	out.Token = plain
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request, p *Principal) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeProblem(w, r, http.StatusNotFound, "No such token.", nil)
		return
	}
	n, err := s.q.RevokeAPIToken(r.Context(), db.RevokeAPITokenParams{ID: id, UserID: p.User.ID})
	if err != nil {
		s.internalError(w, r, "revoke token", err)
		return
	}
	if n == 0 {
		writeProblem(w, r, http.StatusNotFound, "No such token.", nil)
		return
	}
	s.audit(r, s.q, p, "auth.token_revoke", "api_token", id.String(), "success", nil)
	w.WriteHeader(http.StatusNoContent)
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[n:]
}
