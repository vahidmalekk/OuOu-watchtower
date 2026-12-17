// Package api implements the REST API: routing, middleware, authentication and handlers.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/watchtower-easm/watchtower/internal/auth"
	"github.com/watchtower-easm/watchtower/internal/config"
	"github.com/watchtower-easm/watchtower/internal/hostmetrics"
	"github.com/watchtower-easm/watchtower/internal/obs"
	"github.com/watchtower-easm/watchtower/internal/scheduler"
	"github.com/watchtower-easm/watchtower/internal/secretbox"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// BuildInfo identifies the running binary.
type BuildInfo struct {
	Version string
	Commit  string
}

// Server holds the API's dependencies. All state lives in PostgreSQL except rate-limit buckets.
type Server struct {
	cfg             config.Config
	log             *slog.Logger
	pool            *pgxpool.Pool
	q               *db.Queries
	hasher          *auth.Hasher
	metrics         *obs.Metrics
	build           BuildInfo
	started         time.Time
	expectedVersion int64
	trusted         []netip.Prefix
	publicOrigin    string
	secureCookies   bool
	limiter         *auth.KeyedLimiter
	authLimiter     *auth.KeyedLimiter
	setupToken      func() (string, error)
	box             *secretbox.Box
	sched           *scheduler.Scheduler
	host            *hostmetrics.Sampler
}

// Options are the constructor arguments for Server.
type Options struct {
	Config          config.Config
	Logger          *slog.Logger
	Pool            *pgxpool.Pool
	Hasher          *auth.Hasher
	Metrics         *obs.Metrics
	Build           BuildInfo
	ExpectedVersion int64
	// SetupToken returns the one-time setup token; empty means none is available.
	SetupToken func() (string, error)
	// Box encrypts stored secrets; nil disables credential and channel storage.
	Box *secretbox.Box
	// Scheduler is reported in system status; may be nil.
	Scheduler *scheduler.Scheduler
	// Host samples processor, memory, storage and disk activity for system status; may be nil.
	Host *hostmetrics.Sampler
}

func New(o Options) (*Server, error) {
	trusted, err := o.Config.Server.TrustedProxyPrefixes()
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg: o.Config, log: o.Logger, pool: o.Pool, q: db.New(o.Pool), hasher: o.Hasher, metrics: o.Metrics,
		build: o.Build, started: time.Now().UTC(), expectedVersion: o.ExpectedVersion, trusted: trusted,
		limiter:     auth.NewKeyedLimiter(o.Config.Server.RateLimitRPS, o.Config.Server.RateLimitBurst),
		authLimiter: auth.NewKeyedLimiter(o.Config.Auth.AuthRatePerMinute/60, int(o.Config.Auth.AuthRatePerMinute)),
		setupToken:  o.SetupToken,
		box:         o.Box,
		sched:       o.Scheduler,
		host:        o.Host,
	}
	if o.Config.Server.PublicURL != "" {
		u, _ := url.Parse(o.Config.Server.PublicURL)
		s.publicOrigin = u.Scheme + "://" + u.Host
		s.secureCookies = u.Scheme == "https"
	}
	return s, nil
}

// Maintain runs periodic housekeeping until ctx is cancelled.
func (s *Server) Maintain(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.limiter.Sweep()
			s.authLimiter.Sweep()
			if n, err := s.q.DeleteExpiredSessions(ctx); err != nil {
				s.log.Warn("session cleanup failed", "error", err.Error())
			} else if n > 0 {
				s.log.Info("expired sessions removed", "count", n)
			}
		}
	}
}

// Handler returns the complete HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)

	mux.HandleFunc("GET /api/v1/setup/status", s.handleSetupStatus)
	mux.HandleFunc("POST /api/v1/setup", s.public(s.handleSetup))
	mux.HandleFunc("POST /api/v1/auth/login", s.public(s.handleLogin))
	mux.HandleFunc("POST /api/v1/auth/logout", s.authed(auth.RoleViewer, s.handleLogout))
	mux.HandleFunc("GET /api/v1/auth/session", s.authed(auth.RoleViewer, s.handleSession))
	mux.HandleFunc("POST /api/v1/auth/password", s.authed(auth.RoleViewer, s.handleChangePassword))
	mux.HandleFunc("GET /api/v1/auth/tokens", s.authed(auth.RoleViewer, s.handleListTokens))
	mux.HandleFunc("POST /api/v1/auth/tokens", s.authed(auth.RoleViewer, s.handleCreateToken))
	mux.HandleFunc("DELETE /api/v1/auth/tokens/{id}", s.authed(auth.RoleViewer, s.handleRevokeToken))

	mux.HandleFunc("GET /api/v1/users", s.authed(auth.RoleAdmin, s.handleListUsers))
	mux.HandleFunc("POST /api/v1/users", s.authed(auth.RoleAdmin, s.handleCreateUser))
	mux.HandleFunc("PATCH /api/v1/users/{id}", s.authed(auth.RoleAdmin, s.handleUpdateUser))
	mux.HandleFunc("GET /api/v1/audit-logs", s.authed(auth.RoleAdmin, s.handleListAuditLogs))
	mux.HandleFunc("GET /api/v1/system/status", s.authed(auth.RoleViewer, s.handleSystemStatus))
	mux.HandleFunc("GET /api/v1/dashboard", s.authed(auth.RoleViewer, s.handleDashboard))
	mux.HandleFunc("GET /api/v1/meta", s.authed(auth.RoleViewer, s.handleMeta))

	mux.HandleFunc("GET /api/v1/projects", s.authed(auth.RoleViewer, s.handleListProjects))
	mux.HandleFunc("POST /api/v1/projects", s.authed(auth.RoleOperator, s.handleCreateProject))
	mux.HandleFunc("GET /api/v1/projects/{id}", s.authed(auth.RoleViewer, s.handleGetProject))
	mux.HandleFunc("PUT /api/v1/projects/{id}", s.authed(auth.RoleOperator, s.handleUpdateProject))
	mux.HandleFunc("DELETE /api/v1/projects/{id}", s.authed(auth.RoleAdmin, s.handleDeleteProject))
	mux.HandleFunc("POST /api/v1/projects/{id}/scans", s.authed(auth.RoleOperator, s.handleStartScan))
	mux.HandleFunc("POST /api/v1/targets/validate", s.authed(auth.RoleViewer, s.handleValidateTargets))

	mux.HandleFunc("GET /api/v1/scans", s.authed(auth.RoleViewer, s.handleListScans))
	mux.HandleFunc("GET /api/v1/scans/{id}", s.authed(auth.RoleViewer, s.handleGetScan))
	mux.HandleFunc("POST /api/v1/scans/{id}/cancel", s.authed(auth.RoleOperator, s.handleCancelScan))

	mux.HandleFunc("GET /api/v1/assets", s.authed(auth.RoleViewer, s.handleListAssets))
	mux.HandleFunc("GET /api/v1/assets/export", s.authed(auth.RoleViewer, s.handleExportAssets))
	mux.HandleFunc("GET /api/v1/assets/services", s.authed(auth.RoleViewer, s.handleAssetServices))
	mux.HandleFunc("GET /api/v1/assets/{id}", s.authed(auth.RoleViewer, s.handleGetAsset))
	mux.HandleFunc("GET /api/v1/assets/{id}/screenshot", s.authed(auth.RoleViewer, s.handleGetAssetScreenshot))
	mux.HandleFunc("GET /api/v1/screenshots", s.authed(auth.RoleViewer, s.handleListScreenshots))
	mux.HandleFunc("POST /api/v1/assets/{id}/promote", s.authed(auth.RoleOperator, s.handlePromoteAsset))
	mux.HandleFunc("GET /api/v1/events", s.authed(auth.RoleViewer, s.handleListEvents))
	mux.HandleFunc("GET /api/v1/alerts", s.authed(auth.RoleViewer, s.handleListAlerts))
	mux.HandleFunc("POST /api/v1/alerts/{id}/close", s.authed(auth.RoleOperator, s.handleCloseAlert))
	mux.HandleFunc("POST /api/v1/alerts/{id}/reopen", s.authed(auth.RoleOperator, s.handleReopenAlert))
	mux.HandleFunc("GET /api/v1/vulnerabilities", s.authed(auth.RoleViewer, s.handleListVulnerabilities))
	mux.HandleFunc("GET /api/v1/vulnerabilities/{id}", s.authed(auth.RoleViewer, s.handleGetVulnerability))
	mux.HandleFunc("PATCH /api/v1/vulnerabilities/{id}", s.authed(auth.RoleOperator, s.handleTriageVulnerability))
	mux.HandleFunc("GET /api/v1/projects/{id}/vulnerability-report", s.authed(auth.RoleViewer, s.handleProjectVulnReport))
	mux.HandleFunc("GET /api/v1/nuclei", s.authed(auth.RoleViewer, s.handleNucleiStatus))
	mux.HandleFunc("GET /api/v1/nuclei/templates", s.authed(auth.RoleViewer, s.handleListNucleiTemplates))
	mux.HandleFunc("POST /api/v1/nuclei/update", s.authed(auth.RoleAdmin, s.handleNucleiUpdate))

	mux.HandleFunc("GET /api/v1/tools", s.authed(auth.RoleViewer, s.handleListTools))
	mux.HandleFunc("PATCH /api/v1/tools/{id}", s.authed(auth.RoleAdmin, s.handleUpdateTool))
	mux.HandleFunc("GET /api/v1/credentials", s.authed(auth.RoleAdmin, s.handleListCredentials))
	mux.HandleFunc("PUT /api/v1/credentials/{provider}", s.authed(auth.RoleAdmin, s.handlePutCredential))
	mux.HandleFunc("DELETE /api/v1/credentials/{provider}", s.authed(auth.RoleAdmin, s.handleDeleteCredential))
	mux.HandleFunc("GET /api/v1/ai/providers", s.authed(auth.RoleAdmin, s.handleListAIProviders))
	mux.HandleFunc("PUT /api/v1/ai/providers/{provider}", s.authed(auth.RoleAdmin, s.handlePutAIProvider))
	mux.HandleFunc("DELETE /api/v1/ai/providers/{provider}", s.authed(auth.RoleAdmin, s.handleDeleteAIProvider))
	mux.HandleFunc("POST /api/v1/ai/providers/{provider}/test", s.authed(auth.RoleAdmin, s.handleTestAIProvider))
	mux.HandleFunc("GET /api/v1/ai/chat", s.authed(auth.RoleOperator, s.handleAIChatStatus))
	mux.HandleFunc("GET /api/v1/ai/conversations", s.authed(auth.RoleOperator, s.handleListAIConversations))
	mux.HandleFunc("POST /api/v1/ai/conversations", s.authed(auth.RoleOperator, s.handleCreateAIConversation))
	mux.HandleFunc("GET /api/v1/ai/conversations/{id}", s.authed(auth.RoleOperator, s.handleGetAIConversation))
	mux.HandleFunc("DELETE /api/v1/ai/conversations/{id}", s.authed(auth.RoleOperator, s.handleDeleteAIConversation))
	mux.HandleFunc("POST /api/v1/ai/conversations/{id}/messages", s.authed(auth.RoleOperator, s.handleAskAI))
	mux.HandleFunc("GET /api/v1/ai/reviews", s.authed(auth.RoleViewer, s.handleListAIReviews))
	mux.HandleFunc("GET /api/v1/ai/reviews/{kind}/{id}", s.authed(auth.RoleViewer, s.handleGetAIReview))
	mux.HandleFunc("POST /api/v1/ai/reviews/{kind}/{id}", s.authed(auth.RoleOperator, s.handleRequestAIReview))

	mux.HandleFunc("GET /api/v1/notification-channels", s.authed(auth.RoleOperator, s.handleListChannels))
	mux.HandleFunc("POST /api/v1/notification-channels", s.authed(auth.RoleOperator, s.handleCreateChannel))
	mux.HandleFunc("PUT /api/v1/notification-channels/{id}", s.authed(auth.RoleOperator, s.handleUpdateChannel))
	mux.HandleFunc("DELETE /api/v1/notification-channels/{id}", s.authed(auth.RoleOperator, s.handleDeleteChannel))
	mux.HandleFunc("POST /api/v1/notification-channels/{id}/test", s.authed(auth.RoleOperator, s.handleTestChannel))
	mux.HandleFunc("GET /api/v1/notification-channels/{id}/subscribers", s.authed(auth.RoleOperator, s.handleListSubscribers))
	mux.HandleFunc("PATCH /api/v1/notification-channels/{id}/subscribers/{chat_id}", s.authed(auth.RoleOperator, s.handleSetSubscriber))
	mux.HandleFunc("GET /api/v1/notification-deliveries", s.authed(auth.RoleOperator, s.handleListDeliveries))
	mux.HandleFunc("GET /api/v1/notification-deliveries/{id}", s.authed(auth.RoleOperator, s.handleGetDelivery))
	mux.HandleFunc("GET /api/v1/workers", s.authed(auth.RoleViewer, s.handleListWorkers))
	mux.HandleFunc("GET /api/v1/workers/settings", s.authed(auth.RoleViewer, s.handleGetWorkerSettings))
	mux.HandleFunc("PUT /api/v1/workers/settings", s.authed(auth.RoleAdmin, s.handlePutWorkerSettings))

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, r, http.StatusNotFound, "No such API endpoint.", nil)
	})

	var h http.Handler = mux
	h = s.observe(h) // innermost: must see the *http.Request the mux annotates with its pattern
	h = s.limitBody(h)
	h = s.rateLimit(h)
	h = s.securityHeaders(h)
	h = s.requestContext(h)
	h = s.recoverPanic(h)
	return h
}

// metricMethod is the request method as a metric label: one of a fixed set. The method is chosen by
// the client, and every distinct label value is a time series that is kept for the life of the
// process, so an unknown method is counted as OTHER.
func metricMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
		return m
	}
	return "OTHER"
}

// Routes lists the method+path patterns served under /api/v1 (used by the OpenAPI contract test).
func Routes() []string {
	return []string{
		"GET /api/v1/setup/status", "POST /api/v1/setup", "POST /api/v1/auth/login", "POST /api/v1/auth/logout",
		"GET /api/v1/auth/session", "POST /api/v1/auth/password", "GET /api/v1/auth/tokens", "POST /api/v1/auth/tokens",
		"DELETE /api/v1/auth/tokens/{id}", "GET /api/v1/users", "POST /api/v1/users", "PATCH /api/v1/users/{id}",
		"GET /api/v1/audit-logs", "GET /api/v1/system/status", "GET /api/v1/dashboard", "GET /api/v1/meta",
		"GET /api/v1/projects", "POST /api/v1/projects", "GET /api/v1/projects/{id}", "PUT /api/v1/projects/{id}", "DELETE /api/v1/projects/{id}",
		"POST /api/v1/projects/{id}/scans", "POST /api/v1/targets/validate",
		"GET /api/v1/scans", "GET /api/v1/scans/{id}", "POST /api/v1/scans/{id}/cancel",
		"GET /api/v1/assets", "GET /api/v1/assets/export", "GET /api/v1/assets/services", "GET /api/v1/assets/{id}", "GET /api/v1/assets/{id}/screenshot", "GET /api/v1/screenshots", "POST /api/v1/assets/{id}/promote", "GET /api/v1/events", "GET /api/v1/alerts", "POST /api/v1/alerts/{id}/close", "POST /api/v1/alerts/{id}/reopen", "GET /api/v1/vulnerabilities", "GET /api/v1/vulnerabilities/{id}", "PATCH /api/v1/vulnerabilities/{id}",
		"GET /api/v1/projects/{id}/vulnerability-report", "GET /api/v1/nuclei", "GET /api/v1/nuclei/templates", "POST /api/v1/nuclei/update",
		"GET /api/v1/tools", "PATCH /api/v1/tools/{id}",
		"GET /api/v1/credentials", "PUT /api/v1/credentials/{provider}", "DELETE /api/v1/credentials/{provider}",
		"GET /api/v1/ai/providers", "PUT /api/v1/ai/providers/{provider}", "DELETE /api/v1/ai/providers/{provider}", "POST /api/v1/ai/providers/{provider}/test",
		"GET /api/v1/ai/chat", "GET /api/v1/ai/conversations", "POST /api/v1/ai/conversations", "GET /api/v1/ai/conversations/{id}",
		"DELETE /api/v1/ai/conversations/{id}", "POST /api/v1/ai/conversations/{id}/messages",
		"GET /api/v1/ai/reviews", "GET /api/v1/ai/reviews/{kind}/{id}", "POST /api/v1/ai/reviews/{kind}/{id}",
		"GET /api/v1/notification-channels", "POST /api/v1/notification-channels", "PUT /api/v1/notification-channels/{id}",
		"DELETE /api/v1/notification-channels/{id}", "POST /api/v1/notification-channels/{id}/test",
		"GET /api/v1/notification-channels/{id}/subscribers", "PATCH /api/v1/notification-channels/{id}/subscribers/{chat_id}",
		"GET /api/v1/notification-deliveries", "GET /api/v1/notification-deliveries/{id}", "GET /api/v1/workers", "GET /api/v1/workers/settings", "PUT /api/v1/workers/settings",
	}
}

// ---- request context -------------------------------------------------------------------------

type ctxKey int

const (
	ctxCorrelation ctxKey = iota
	ctxClientIP
)

func correlationID(ctx context.Context) string { v, _ := ctx.Value(ctxCorrelation).(string); return v }
func clientIP(ctx context.Context) string      { v, _ := ctx.Value(ctxClientIP).(string); return v }

var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{8,64}$`)

func (s *Server) resolveClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	remote = remote.Unmap()
	for _, p := range s.trusted {
		if p.Contains(remote) {
			if fwd, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
				return fwd.Unmap().String()
			}
			break
		}
	}
	return remote.String()
}

func (s *Server) requestContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if !requestIDRe.MatchString(id) {
			id = uuid.Must(uuid.NewV7()).String()
		}
		ip := s.resolveClientIP(r)
		ctx := context.WithValue(r.Context(), ctxCorrelation, id)
		ctx = context.WithValue(ctx, ctxClientIP, ip)
		ctx = obs.WithLogger(ctx, s.log.With("correlation_id", id))
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				s.log.Error("panic in request handler", "panic", fmt.Sprint(rec), "stack", string(debug.Stack()),
					"method", r.Method, "path", r.URL.Path)
				writeProblem(w, r, http.StatusInternalServerError, "Internal error.", nil)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		if !s.limiter.Allow(clientIP(r.Context())) {
			s.tooMany(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) tooMany(w http.ResponseWriter, r *http.Request) {
	if s.metrics != nil {
		s.metrics.RateLimited.Inc()
	}
	w.Header().Set("Retry-After", "5")
	writeProblem(w, r, http.StatusTooManyRequests, "Too many requests. Slow down and retry shortly.", nil)
}

func (s *Server) limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, s.cfg.Server.MaxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Server) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		route := r.Pattern
		if route == "" || route == "/api/" {
			route = "unmatched"
		}
		elapsed := time.Since(start)
		if s.metrics != nil {
			method := metricMethod(r.Method)
			s.metrics.HTTPRequests.WithLabelValues(route, method, fmt.Sprintf("%dxx", sw.status/100)).Inc()
			s.metrics.HTTPDuration.WithLabelValues(route, method).Observe(elapsed.Seconds())
		}
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			return
		}
		obs.Logger(r.Context(), s.log).Info("http request", "method", r.Method, "route", route, "path", r.URL.Path,
			"status", sw.status, "duration_ms", elapsed.Milliseconds(), "client_ip", clientIP(r.Context()))
	})
}

// ---- authentication and authorization --------------------------------------------------------

// Principal is the authenticated caller.
type Principal struct {
	User      db.User
	Via       string // "session" or "token"
	SessionID uuid.UUID
	CSRF      string
	Expires   time.Time
}

type authedHandler func(w http.ResponseWriter, r *http.Request, p *Principal)

func unsafeMethod(m string) bool {
	return m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions
}

// originAllowed implements the same-origin check for browser requests. Requests without an Origin
// header come from non-browser clients, which carry no ambient credentials.
func (s *Server) originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	if s.publicOrigin != "" && origin == s.publicOrigin {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host != "" && u.Host == r.Host
}

// public wraps unauthenticated state-changing endpoints (login, setup).
func (s *Server) public(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authLimiter.Allow(clientIP(r.Context())) {
			s.tooMany(w, r)
			return
		}
		if !s.originAllowed(r) {
			writeProblem(w, r, http.StatusForbidden, "Cross-origin request refused.", nil)
			return
		}
		h(w, r)
	}
}

var errUnauthenticated = errors.New("unauthenticated")

func (s *Server) authenticate(r *http.Request) (*Principal, error) {
	ctx := r.Context()
	if hdr := r.Header.Get("Authorization"); hdr != "" {
		token, ok := strings.CutPrefix(hdr, "Bearer ")
		if !ok || !strings.HasPrefix(token, auth.APITokenPrefix) || len(token) > 200 {
			return nil, errUnauthenticated
		}
		t, err := s.q.GetActiveAPITokenByHash(ctx, auth.HashToken(token))
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, errUnauthenticated
			}
			return nil, err
		}
		u, err := s.q.GetUserByID(ctx, t.UserID)
		if err != nil || u.Status != "active" {
			if err == nil || errors.Is(err, pgx.ErrNoRows) {
				return nil, errUnauthenticated
			}
			return nil, err
		}
		if err := s.q.TouchAPIToken(ctx, t.ID); err != nil {
			obs.Logger(ctx, s.log).Warn("could not record API token use", "error", err.Error())
		}
		return &Principal{User: u, Via: "token"}, nil
	}
	c, err := r.Cookie(s.cfg.Auth.CookieName)
	if err != nil || c.Value == "" || len(c.Value) > 200 {
		return nil, errUnauthenticated
	}
	sess, err := s.q.GetActiveSessionByTokenHash(ctx, auth.HashToken(c.Value))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errUnauthenticated
		}
		return nil, err
	}
	u, err := s.q.GetUserByID(ctx, sess.UserID)
	if err != nil || u.Status != "active" {
		if err == nil || errors.Is(err, pgx.ErrNoRows) {
			return nil, errUnauthenticated
		}
		return nil, err
	}
	idle := time.Now().Add(s.cfg.Auth.SessionIdleTimeout)
	if err := s.q.TouchSession(ctx, db.TouchSessionParams{IdleExpiresAt: idle, ID: sess.ID}); err != nil {
		obs.Logger(ctx, s.log).Warn("could not extend session", "error", err.Error())
	}
	exp := sess.IdleExpiresAt
	if sess.AbsoluteExpiresAt.Before(exp) {
		exp = sess.AbsoluteExpiresAt
	}
	return &Principal{User: u, Via: "session", SessionID: sess.ID, CSRF: sess.CsrfToken, Expires: exp}, nil
}

// authed requires an authenticated principal holding at least minRole. Cookie-authenticated
// state-changing requests must also pass the origin check and present the session's CSRF token.
func (s *Server) authed(minRole string, h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticate(r)
		if err != nil {
			if errors.Is(err, errUnauthenticated) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="watchtower"`)
				writeProblem(w, r, http.StatusUnauthorized, "Authentication required.", nil)
				return
			}
			s.internalError(w, r, "authenticate", err)
			return
		}
		if p.Via == "session" && unsafeMethod(r.Method) {
			got := r.Header.Get("X-CSRF-Token")
			if !s.originAllowed(r) || subtle.ConstantTimeCompare([]byte(got), []byte(p.CSRF)) != 1 {
				s.audit(r, s.q, p, "auth.csrf_rejected", "", "", "denied", nil)
				writeProblem(w, r, http.StatusForbidden, "Missing or invalid CSRF token.", nil)
				return
			}
		}
		if !auth.RoleAllows(p.User.Role, minRole) {
			s.audit(r, s.q, p, "authz.denied", "route", r.Method+" "+r.URL.Path, "denied", map[string]any{"required_role": minRole})
			writeProblem(w, r, http.StatusForbidden, "Your role does not permit this action.", nil)
			return
		}
		ctx := obs.WithLogger(r.Context(), obs.Logger(r.Context(), s.log).With("user_id", p.User.ID.String()))
		h(w, r.WithContext(ctx), p)
	}
}

func (s *Server) internalError(w http.ResponseWriter, r *http.Request, op string, err error) {
	if errors.Is(err, auth.ErrBusy) || errors.Is(err, context.DeadlineExceeded) {
		w.Header().Set("Retry-After", "2")
		writeProblem(w, r, http.StatusServiceUnavailable, "The server is busy. Retry shortly.", nil)
		return
	}
	obs.Logger(r.Context(), s.log).Error("request failed", "operation", op, "error", err.Error())
	var connErr *pgconn.ConnectError
	if errors.As(err, &connErr) {
		w.Header().Set("Retry-After", "5")
		writeProblem(w, r, http.StatusServiceUnavailable, "The database is not available. Retry shortly.", nil)
		return
	}
	writeProblem(w, r, http.StatusInternalServerError, "Internal error.", nil)
}

// audit appends an audit entry. q may be bound to a transaction so the entry commits atomically
// with the change it records. A failure to write is logged and counted, never silently dropped.
func (s *Server) audit(r *http.Request, q *db.Queries, p *Principal, action, objectType, objectID, outcome string, details map[string]any) {
	ctx := r.Context()
	params := db.InsertAuditLogParams{
		ID: uuid.Must(uuid.NewV7()), ActorType: "anonymous", Action: action, ObjectType: objectType, ObjectID: objectID,
		Outcome: outcome, Ip: clientIP(ctx), CorrelationID: correlationID(ctx), Details: []byte("{}"),
	}
	if p != nil {
		id := p.User.ID
		params.ActorUserID = &id
		params.ActorLabel = p.User.Email
		params.ActorType = "user"
		if p.Via == "token" {
			params.ActorType = "token"
		}
	}
	if len(details) > 0 {
		if b, err := json.Marshal(details); err == nil {
			params.Details = b
		}
	}
	if err := q.InsertAuditLog(context.WithoutCancel(ctx), params); err != nil {
		if s.metrics != nil {
			s.metrics.AuditFailures.Inc()
		}
		obs.Logger(ctx, s.log).Error("audit log write failed", "action", action, "outcome", outcome, "error", err.Error())
	}
}

func (s *Server) authEvent(kind, outcome string) {
	if s.metrics != nil {
		s.metrics.AuthEvents.WithLabelValues(kind, outcome).Inc()
	}
}
