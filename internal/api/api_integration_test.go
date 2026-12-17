package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/watchtower-easm/watchtower/internal/api"
	"github.com/watchtower-easm/watchtower/internal/auth"
	"github.com/watchtower-easm/watchtower/internal/config"
	"github.com/watchtower-easm/watchtower/internal/migrate"
	"github.com/watchtower-easm/watchtower/internal/obs"
	"github.com/watchtower-easm/watchtower/internal/secretbox"
)

const (
	setupToken    = "setup-token-0123456789abcdef"
	adminPassword = "Adm1n-password-for-tests"
	appPassword   = "apppassword0123456789"
)

var testBox, _ = secretbox.New(bytes.Repeat([]byte{3}, 32))

// env is one isolated API instance on its own freshly migrated database.
type env struct {
	t      *testing.T
	url    string
	pool   *pgxpool.Pool
	logs   *syncBuffer
	server *httptest.Server
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func newEnv(t *testing.T, tweak func(*config.Config)) *env {
	t.Helper()
	base := os.Getenv("WATCHTOWER_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("WATCHTOWER_TEST_DATABASE_URL not set; run scripts/dev.sh gotest")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	dbName := fmt.Sprintf("wt_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+dbName); err != nil {
		t.Fatalf("create database: %v", err)
	}
	u, _ := url.Parse(base)
	u.Path = "/" + dbName
	ownerDSN := u.String()
	res, err := migrate.Run(ctx, ownerDSN, "watchtower_app", appPassword)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	expected, err := migrate.Expected()
	if err != nil || res.Version != expected {
		t.Fatalf("schema version %d, expected %d (%v)", res.Version, expected, err)
	}
	u.User = url.UserPassword("watchtower_app", appPassword)
	pool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Auth.Argon2MemoryKiB = 8 * 1024
	cfg.Auth.Argon2Iterations = 1
	cfg.Auth.AuthRatePerMinute = 6000
	cfg.Server.RateLimitRPS = 5000
	cfg.Server.RateLimitBurst = 5000
	if tweak != nil {
		tweak(&cfg)
	}
	logs := &syncBuffer{}
	hasher, err := auth.NewHasher(auth.Params{MemoryKiB: cfg.Auth.Argon2MemoryKiB, Iterations: 1, Parallelism: 1}, 4)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := api.New(api.Options{Config: cfg, Logger: obs.NewLogger(logs, "debug", &obs.Redactor{}), Pool: pool, Hasher: hasher,
		Metrics: obs.NewMetrics("test", pool), Build: api.BuildInfo{Version: "test"}, ExpectedVersion: expected,
		SetupToken: func() (string, error) { return setupToken, nil }, Box: testBox})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	e := &env{t: t, url: ts.URL, pool: pool, logs: logs, server: ts}
	t.Cleanup(func() {
		ts.Close()
		pool.Close()
		admin.Exec(ctx, "DROP DATABASE "+dbName+" WITH (FORCE)")
		admin.Close(ctx)
	})
	return e
}

// client is a browser-like API client: cookie jar plus CSRF token handling.
type client struct {
	e    *env
	http *http.Client
	csrf string
	hdr  map[string]string
}

func (e *env) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{e: e, http: &http.Client{Jar: jar, Timeout: 20 * time.Second}, hdr: map[string]string{}}
}

type resp struct {
	status int
	body   []byte
	header http.Header
}

func (r resp) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("response is not JSON: %s", r.body)
	}
	return m
}

func (c *client) do(method, path string, body any) resp {
	c.e.t.Helper()
	var rd io.Reader
	if s, ok := body.(string); ok {
		rd = strings.NewReader(s)
	} else if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.e.url+path, rd)
	if err != nil {
		c.e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	for k, v := range c.hdr {
		req.Header.Set(k, v)
	}
	res, err := c.http.Do(req)
	if err != nil {
		c.e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{status: res.StatusCode, body: b, header: res.Header}
}

func (c *client) want(status int, method, path string, body any) resp {
	c.e.t.Helper()
	r := c.do(method, path, body)
	if r.status != status {
		c.e.t.Fatalf("%s %s: status %d, want %d; body: %s", method, path, r.status, status, r.body)
	}
	return r
}

func (c *client) login(email, password string) {
	c.e.t.Helper()
	r := c.want(200, "POST", "/api/v1/auth/login", map[string]string{"email": email, "password": password})
	c.csrf, _ = r.json(c.e.t)["csrf_token"].(string)
	if c.csrf == "" {
		c.e.t.Fatal("login returned no CSRF token")
	}
}

func (e *env) setupAdmin() *client {
	e.t.Helper()
	c := e.client()
	c.want(201, "POST", "/api/v1/setup", map[string]string{"setup_token": setupToken, "email": "admin@example.com",
		"display_name": "Admin", "password": adminPassword})
	c.login("admin@example.com", adminPassword)
	return c
}

func (e *env) auditCount(action, outcome string) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), "SELECT count(*) FROM audit_logs WHERE action=$1 AND outcome=$2", action, outcome).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestFirstRunSetup(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()

	if got := c.want(200, "GET", "/api/v1/setup/status", nil).json(t)["setup_required"]; got != true {
		t.Fatalf("setup_required = %v before setup", got)
	}
	// Nothing is usable before setup, and there are no default credentials.
	c.want(401, "GET", "/api/v1/system/status", nil)
	c.want(401, "POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": "admin"})

	good := map[string]string{"setup_token": setupToken, "email": "admin@example.com", "display_name": "Admin", "password": adminPassword}
	bad := map[string]string{"setup_token": "wrong", "email": "admin@example.com", "display_name": "Admin", "password": adminPassword}
	c.want(403, "POST", "/api/v1/setup", bad)
	if e.auditCount("setup.attempt", "denied") != 1 {
		t.Error("rejected setup attempt not audited")
	}
	weak := map[string]string{"setup_token": setupToken, "email": "not-an-email", "display_name": "", "password": "short"}
	r := c.want(422, "POST", "/api/v1/setup", weak).json(t)
	errs, _ := r["errors"].(map[string]any)
	for _, f := range []string{"email", "display_name", "password"} {
		if errs[f] == nil {
			t.Errorf("missing field error for %s: %v", f, r)
		}
	}

	// Concurrent valid setups: exactly one may win.
	var wg sync.WaitGroup
	codes := make([]int, 6)
	for i := range codes {
		wg.Add(1)
		go func(i int) { defer wg.Done(); codes[i] = e.client().do("POST", "/api/v1/setup", good).status }(i)
	}
	wg.Wait()
	created := 0
	for _, code := range codes {
		if code == 201 {
			created++
		} else if code != 409 {
			t.Errorf("unexpected status %d from concurrent setup", code)
		}
	}
	if created != 1 {
		t.Fatalf("%d administrators created by concurrent setup, want exactly 1 (%v)", created, codes)
	}
	c.want(409, "POST", "/api/v1/setup", good)
	if got := c.want(200, "GET", "/api/v1/setup/status", nil).json(t)["setup_required"]; got != false {
		t.Fatalf("setup_required = %v after setup", got)
	}
}

func TestLoginSessionCSRFLogout(t *testing.T) {
	e := newEnv(t, nil)
	c := e.setupAdmin()

	s := c.want(200, "GET", "/api/v1/auth/session", nil).json(t)
	if s["user"].(map[string]any)["role"] != "admin" || s["via"] != "session" {
		t.Fatalf("unexpected session: %v", s)
	}
	// Cookie flags.
	u, _ := url.Parse(e.url)
	ck := c.http.Jar.Cookies(u)
	if len(ck) != 1 || ck[0].Name != "wt_session" {
		t.Fatalf("cookies: %v", ck)
	}
	r := e.client().do("POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": adminPassword})
	sc := r.header.Get("Set-Cookie")
	if !strings.Contains(sc, "HttpOnly") || !strings.Contains(sc, "SameSite=Strict") || !strings.Contains(sc, "Path=/") {
		t.Errorf("session cookie lacks protections: %s", sc)
	}
	// The raw token must not be stored.
	var stored int
	e.pool.QueryRow(context.Background(), "SELECT count(*) FROM sessions WHERE encode(token_hash,'escape') = $1", ck[0].Value).Scan(&stored)
	if stored != 0 {
		t.Error("session token stored unhashed")
	}

	// CSRF: state-changing request without the token, with a wrong token, and cross-origin.
	saved := c.csrf
	c.csrf = ""
	c.want(403, "POST", "/api/v1/auth/tokens", map[string]any{"name": "x"})
	c.csrf = "0000"
	c.want(403, "POST", "/api/v1/auth/tokens", map[string]any{"name": "x"})
	c.csrf = saved
	c.hdr["Origin"] = "https://evil.example"
	c.want(403, "POST", "/api/v1/auth/tokens", map[string]any{"name": "x"})
	delete(c.hdr, "Origin")
	if e.auditCount("auth.csrf_rejected", "denied") != 3 {
		t.Errorf("CSRF rejections audited: %d, want 3", e.auditCount("auth.csrf_rejected", "denied"))
	}
	// Cross-origin login is refused even with valid credentials.
	x := e.client()
	x.hdr["Origin"] = "https://evil.example"
	x.want(403, "POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": adminPassword})
	// Same-origin header is accepted.
	c.hdr["Origin"] = e.url
	c.want(201, "POST", "/api/v1/auth/tokens", map[string]any{"name": "same-origin"})
	delete(c.hdr, "Origin")

	// Body hardening.
	c.want(400, "POST", "/api/v1/auth/tokens", `{"name":"x","admin":true}`)
	c.want(400, "POST", "/api/v1/auth/tokens", `{"name":"x"}{"name":"y"}`)
	c.want(413, "POST", "/api/v1/auth/tokens", `{"name":"`+strings.Repeat("a", 2<<20)+`"}`)
	c.hdr["Content-Type"] = "text/plain"
	c.want(415, "POST", "/api/v1/auth/tokens", `{"name":"x"}`)
	delete(c.hdr, "Content-Type")

	c.want(204, "POST", "/api/v1/auth/logout", nil)
	c.want(401, "GET", "/api/v1/auth/session", nil)
	if e.auditCount("auth.login", "success") < 1 || e.auditCount("auth.logout", "success") != 1 {
		t.Error("login/logout not audited")
	}
}

func TestSessionExpiryAndRevocation(t *testing.T) {
	e := newEnv(t, nil)
	c := e.setupAdmin()
	ctx := context.Background()
	c.want(200, "GET", "/api/v1/auth/session", nil)
	// The application role may update sessions; simulate the idle timeout elapsing.
	if _, err := e.pool.Exec(ctx, "UPDATE sessions SET idle_expires_at = now() - interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	c.want(401, "GET", "/api/v1/auth/session", nil)

	c.login("admin@example.com", adminPassword)
	if _, err := e.pool.Exec(ctx, "UPDATE sessions SET absolute_expires_at = now() - interval '1 second' WHERE revoked_at IS NULL"); err != nil {
		t.Fatal(err)
	}
	c.want(401, "GET", "/api/v1/auth/session", nil)

	// Changing the password ends every other session of that user.
	c.login("admin@example.com", adminPassword)
	other := e.client()
	other.login("admin@example.com", adminPassword)
	c.want(422, "POST", "/api/v1/auth/password", map[string]string{"current_password": "wrong-wrong-wrong", "new_password": "A-new-long-passphrase"})
	c.want(422, "POST", "/api/v1/auth/password", map[string]string{"current_password": adminPassword, "new_password": "short"})
	c.want(204, "POST", "/api/v1/auth/password", map[string]string{"current_password": adminPassword, "new_password": "A-new-long-passphrase"})
	other.want(401, "GET", "/api/v1/auth/session", nil)
	c.want(200, "GET", "/api/v1/auth/session", nil)
	e.client().want(401, "POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": adminPassword})
	fresh := e.client()
	fresh.login("admin@example.com", "A-new-long-passphrase")
}

func TestLoginThrottlingAndLockout(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.Auth.LockoutThreshold = 3
		c.Auth.LockoutBase = time.Hour
		c.Auth.LockoutMax = 2 * time.Hour
	})
	e.setupAdmin()
	c := e.client()
	bad := map[string]string{"email": "admin@example.com", "password": "definitely-wrong-pass"}
	var first []byte
	for i := 0; i < 3; i++ {
		first = c.want(401, "POST", "/api/v1/auth/login", bad).body
	}
	// Locked: the correct password is refused too, with a response identical to any other failure.
	locked := c.want(401, "POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": adminPassword})
	unknown := c.want(401, "POST", "/api/v1/auth/login", map[string]string{"email": "nobody@example.com", "password": adminPassword})
	strip := func(b []byte) string {
		var m map[string]any
		json.Unmarshal(b, &m)
		delete(m, "correlation_id")
		out, _ := json.Marshal(m)
		return string(out)
	}
	if strip(locked.body) != strip(unknown.body) || strip(first) != strip(unknown.body) {
		t.Errorf("failure responses differ (account enumeration):\n%s\n%s\n%s", first, locked.body, unknown.body)
	}
	if _, err := e.pool.Exec(context.Background(), "UPDATE users SET locked_until = now() - interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	c.login("admin@example.com", adminPassword)
	var failed int
	e.pool.QueryRow(context.Background(), "SELECT failed_logins FROM users").Scan(&failed)
	if failed != 0 {
		t.Errorf("failed_logins not reset after success: %d", failed)
	}
}

func TestPerAddressRateLimit(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Auth.AuthRatePerMinute = 5 })
	c := e.client()
	limited := 0
	for i := 0; i < 12; i++ {
		r := c.do("POST", "/api/v1/auth/login", map[string]string{"email": "a@example.com", "password": "x-x-x-x-x-x-x"})
		if r.status == 429 {
			limited++
			if r.header.Get("Retry-After") == "" {
				t.Error("429 without Retry-After")
			}
		}
	}
	if limited != 7 {
		t.Fatalf("%d of 12 login attempts rate limited, want 7 (burst 5)", limited)
	}
}

func TestAPITokens(t *testing.T) {
	e := newEnv(t, nil)
	c := e.setupAdmin()
	r := c.want(201, "POST", "/api/v1/auth/tokens", map[string]any{"name": "ci", "expires_in_days": 30}).json(t)
	token, _ := r["token"].(string)
	id, _ := r["id"].(string)
	if !strings.HasPrefix(token, "wtp_") {
		t.Fatalf("token: %v", r)
	}
	list := c.want(200, "GET", "/api/v1/auth/tokens", nil)
	if strings.Contains(string(list.body), token) || strings.Contains(string(list.body), "token_hash") {
		t.Fatal("token list leaks the secret")
	}
	var plain int
	e.pool.QueryRow(context.Background(), "SELECT count(*) FROM api_tokens WHERE encode(token_hash,'escape') = $1", token).Scan(&plain)
	if plain != 0 {
		t.Error("API token stored unhashed")
	}

	bearer := e.client()
	bearer.hdr["Authorization"] = "Bearer " + token
	if s := bearer.want(200, "GET", "/api/v1/auth/session", nil).json(t); s["via"] != "token" || s["csrf_token"] != nil {
		t.Fatalf("token session: %v", s)
	}
	bearer.want(200, "GET", "/api/v1/users", nil) // no CSRF token needed, inherits admin role
	bearer.want(403, "POST", "/api/v1/auth/tokens", map[string]any{"name": "nested"})
	bearer.want(403, "POST", "/api/v1/auth/password", map[string]string{"current_password": adminPassword, "new_password": "Another-long-passphrase"})
	for _, h := range []string{"Bearer wtp_invalid", "Bearer " + token + "x", "Basic abc", "Bearer"} {
		x := e.client()
		x.hdr["Authorization"] = h
		x.want(401, "GET", "/api/v1/auth/session", nil)
	}
	c.want(404, "DELETE", "/api/v1/auth/tokens/not-a-uuid", nil)
	c.want(204, "DELETE", "/api/v1/auth/tokens/"+id, nil)
	c.want(404, "DELETE", "/api/v1/auth/tokens/"+id, nil)
	bearer.want(401, "GET", "/api/v1/auth/session", nil)

	// Expired tokens stop working.
	r = c.want(201, "POST", "/api/v1/auth/tokens", map[string]any{"name": "short"}).json(t)
	bearer.hdr["Authorization"] = "Bearer " + r["token"].(string)
	bearer.want(200, "GET", "/api/v1/auth/session", nil)
	e.pool.Exec(context.Background(), "UPDATE api_tokens SET expires_at = now() - interval '1 second' WHERE id = $1", r["id"])
	bearer.want(401, "GET", "/api/v1/auth/session", nil)
}

func TestRBACAndUserManagement(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	mk := func(email, role string) string {
		r := admin.want(201, "POST", "/api/v1/users", map[string]string{"email": email, "display_name": role, "role": role, "password": "Password-for-" + role})
		return r.json(t)["id"].(string)
	}
	viewerID := mk("viewer@example.com", "viewer")
	mk("operator@example.com", "operator")
	admin.want(409, "POST", "/api/v1/users", map[string]string{"email": "VIEWER@example.com", "display_name": "dup", "role": "viewer", "password": "Password-for-viewer"})
	admin.want(422, "POST", "/api/v1/users", map[string]string{"email": "x@example.com", "display_name": "x", "role": "root", "password": "Password-for-viewer"})

	// Authorization matrix: EVERY route the server registers × anonymous / viewer / operator / admin.
	minRole := map[string]string{
		"GET /api/v1/setup/status": "public", "POST /api/v1/setup": "public", "POST /api/v1/auth/login": "public",
		"POST /api/v1/auth/logout": "viewer", "GET /api/v1/auth/session": "viewer", "POST /api/v1/auth/password": "viewer",
		"GET /api/v1/auth/tokens": "viewer", "POST /api/v1/auth/tokens": "viewer", "DELETE /api/v1/auth/tokens/{id}": "viewer",
		"GET /api/v1/users": "admin", "POST /api/v1/users": "admin", "PATCH /api/v1/users/{id}": "admin",
		"GET /api/v1/audit-logs": "admin", "GET /api/v1/system/status": "viewer", "GET /api/v1/dashboard": "viewer", "GET /api/v1/meta": "viewer",
		"GET /api/v1/projects": "viewer", "POST /api/v1/projects": "operator", "GET /api/v1/projects/{id}": "viewer",
		"PUT /api/v1/projects/{id}": "operator", "DELETE /api/v1/projects/{id}": "admin", "POST /api/v1/projects/{id}/scans": "operator", "POST /api/v1/targets/validate": "viewer",
		"GET /api/v1/scans": "viewer", "GET /api/v1/scans/{id}": "viewer", "POST /api/v1/scans/{id}/cancel": "operator",
		"GET /api/v1/vulnerabilities": "viewer", "GET /api/v1/vulnerabilities/{id}": "viewer", "PATCH /api/v1/vulnerabilities/{id}": "operator",
		"GET /api/v1/projects/{id}/vulnerability-report": "viewer", "GET /api/v1/nuclei": "viewer", "GET /api/v1/assets/{id}/screenshot": "viewer", "GET /api/v1/screenshots": "viewer", "GET /api/v1/nuclei/templates": "viewer", "POST /api/v1/nuclei/update": "admin", "GET /api/v1/assets": "viewer", "GET /api/v1/assets/export": "viewer", "GET /api/v1/assets/services": "viewer", "GET /api/v1/assets/{id}": "viewer", "POST /api/v1/assets/{id}/promote": "operator", "GET /api/v1/events": "viewer", "GET /api/v1/alerts": "viewer", "POST /api/v1/alerts/{id}/close": "operator", "POST /api/v1/alerts/{id}/reopen": "operator",
		"GET /api/v1/tools": "viewer", "PATCH /api/v1/tools/{id}": "admin",
		"GET /api/v1/credentials": "admin", "PUT /api/v1/credentials/{provider}": "admin", "DELETE /api/v1/credentials/{provider}": "admin",
		"GET /api/v1/ai/providers": "admin", "PUT /api/v1/ai/providers/{provider}": "admin", "DELETE /api/v1/ai/providers/{provider}": "admin", "POST /api/v1/ai/providers/{provider}/test": "admin",
		"GET /api/v1/ai/chat": "operator", "GET /api/v1/ai/conversations": "operator", "POST /api/v1/ai/conversations": "operator",
		"GET /api/v1/ai/conversations/{id}": "operator", "DELETE /api/v1/ai/conversations/{id}": "operator", "POST /api/v1/ai/conversations/{id}/messages": "operator",
		"GET /api/v1/ai/reviews": "viewer", "GET /api/v1/ai/reviews/{kind}/{id}": "viewer", "POST /api/v1/ai/reviews/{kind}/{id}": "operator",
		"GET /api/v1/notification-channels": "operator", "POST /api/v1/notification-channels": "operator",
		"PUT /api/v1/notification-channels/{id}": "operator", "DELETE /api/v1/notification-channels/{id}": "operator",
		"POST /api/v1/notification-channels/{id}/test": "operator", "GET /api/v1/notification-deliveries": "operator",
		"GET /api/v1/notification-channels/{id}/subscribers": "operator", "PATCH /api/v1/notification-channels/{id}/subscribers/{chat_id}": "operator",
		"GET /api/v1/notification-deliveries/{id}": "operator", "GET /api/v1/workers": "viewer", "GET /api/v1/workers/settings": "viewer", "PUT /api/v1/workers/settings": "admin",
	}
	clients := map[string]*client{"anonymous": e.client(), "viewer": e.client(), "operator": e.client(), "admin": admin}
	clients["viewer"].login("viewer@example.com", "Password-for-viewer")
	clients["operator"].login("operator@example.com", "Password-for-operator")
	skipAllowed := map[string]bool{"POST /api/v1/auth/logout": true, "POST /api/v1/auth/password": true} // would end the sessions under test
	for _, route := range api.Routes() {
		need, known := minRole[route]
		if !known {
			t.Errorf("route %q has no entry in the authorization matrix", route)
			continue
		}
		if need == "public" {
			continue
		}
		parts := strings.SplitN(route, " ", 2)
		path := strings.NewReplacer("{id}", "00000000-0000-7000-8000-000000000000", "{provider}", "shodan").Replace(parts[1])
		var body any
		if parts[0] != "GET" && parts[0] != "DELETE" {
			body = map[string]string{}
		}
		for role, cl := range clients {
			allowed := role != "anonymous" && auth.RoleAllows(role, need)
			if allowed && skipAllowed[route] {
				continue
			}
			got := cl.do(parts[0], path, body).status
			switch {
			case role == "anonymous" && got != 401:
				t.Errorf("%s as anonymous: %d, want 401", route, got)
			case role != "anonymous" && !allowed && got != 403:
				t.Errorf("%s as %s: %d, want 403", route, role, got)
			case allowed && (got == 401 || got == 403 || got >= 500):
				t.Errorf("%s as %s: %d, want it to be allowed", route, role, got)
			}
		}
	}
	if len(minRole) != len(api.Routes()) {
		t.Errorf("authorization matrix lists %d routes, the server registers %d", len(minRole), len(api.Routes()))
	}
	if e.auditCount("authz.denied", "denied") == 0 {
		t.Error("authorization denials not audited")
	}

	// Last-administrator protection and self-demotion.
	var adminID string
	e.pool.QueryRow(context.Background(), "SELECT id::text FROM users WHERE email='admin@example.com'").Scan(&adminID)
	admin.want(409, "PATCH", "/api/v1/users/"+adminID, map[string]string{"role": "viewer"})
	admin.want(409, "PATCH", "/api/v1/users/"+adminID, map[string]string{"status": "disabled"})
	admin.want(404, "PATCH", "/api/v1/users/00000000-0000-7000-8000-000000000000", map[string]string{"role": "viewer"})

	// Promote, then disabling a user ends their sessions and tokens immediately.
	admin.want(200, "PATCH", "/api/v1/users/"+viewerID, map[string]string{"role": "operator"})
	if clients["viewer"].want(200, "GET", "/api/v1/auth/session", nil).json(t)["user"].(map[string]any)["role"] != "operator" {
		t.Error("role change not effective on next request")
	}
	tok := clients["viewer"].want(201, "POST", "/api/v1/auth/tokens", map[string]any{"name": "t"}).json(t)["token"].(string)
	admin.want(200, "PATCH", "/api/v1/users/"+viewerID, map[string]string{"status": "disabled"})
	clients["viewer"].want(401, "GET", "/api/v1/auth/session", nil)
	b := e.client()
	b.hdr["Authorization"] = "Bearer " + tok
	b.want(401, "GET", "/api/v1/auth/session", nil)
	e.client().want(401, "POST", "/api/v1/auth/login", map[string]string{"email": "viewer@example.com", "password": "Password-for-viewer"})
}

func TestAuditLogIsAppendOnlyAndPaginated(t *testing.T) {
	e := newEnv(t, nil)
	c := e.setupAdmin()
	ctx := context.Background()
	for i := 0; i < 7; i++ {
		c.want(201, "POST", "/api/v1/auth/tokens", map[string]any{"name": fmt.Sprint("t", i)})
	}
	// The application role cannot rewrite history.
	for _, stmt := range []string{"UPDATE audit_logs SET action = 'x'", "DELETE FROM audit_logs", "TRUNCATE audit_logs",
		"UPDATE roles SET rank = 99", "CREATE TABLE evil (id int)", "DROP TABLE users"} {
		if _, err := e.pool.Exec(ctx, stmt); err == nil {
			t.Errorf("application role was allowed to run: %s", stmt)
		}
	}
	seen := map[string]bool{}
	path := "/api/v1/audit-logs?limit=4"
	var last string
	for page := 0; page < 10; page++ {
		m := c.want(200, "GET", path, nil).json(t)
		for _, it := range m["items"].([]any) {
			id := it.(map[string]any)["id"].(string)
			if seen[id] {
				t.Fatalf("duplicate %s across pages", id)
			}
			if last != "" && id >= last {
				t.Fatalf("not in descending order: %s after %s", id, last)
			}
			seen[id], last = true, id
		}
		next, _ := m["next_cursor"].(string)
		if next == "" {
			break
		}
		path = "/api/v1/audit-logs?limit=4&before=" + next
	}
	var total int
	e.pool.QueryRow(ctx, "SELECT count(*) FROM audit_logs").Scan(&total)
	if len(seen) != total || total < 9 {
		t.Fatalf("paginated %d of %d audit entries", len(seen), total)
	}
	c.want(400, "GET", "/api/v1/audit-logs?limit=0", nil)
	c.want(400, "GET", "/api/v1/audit-logs?limit=9999", nil)
	c.want(400, "GET", "/api/v1/audit-logs?before=1%3BDROP%20TABLE%20users", nil)
}

func TestHealthReadinessStatusAndHeaders(t *testing.T) {
	e := newEnv(t, nil)
	c := e.setupAdmin()
	c.want(200, "GET", "/healthz", nil)
	r := c.want(200, "GET", "/readyz", nil)
	if strings.Contains(string(r.body), "version") {
		t.Error("readiness must not disclose details")
	}
	st := c.want(200, "GET", "/api/v1/system/status", nil)
	m := st.json(t)
	comps := map[string]string{}
	for _, it := range m["components"].([]any) {
		cm := it.(map[string]any)
		comps[cm["id"].(string)] = cm["status"].(string)
	}
	// This test instance runs no scheduler and no worker, and the status must say so rather than look healthy.
	if comps["api"] != "ok" || comps["database"] != "ok" || comps["scheduler"] != "down" || comps["workers"] != "down" {
		t.Errorf("components: %v", comps)
	}
	// This test instance collects no host metrics, and the status must say so rather than show zeros.
	if host, _ := m["host"].(map[string]any); host == nil || host["available"] != false || host["cpu"] != nil || host["storage"] != nil {
		t.Errorf("host metrics without a sampler: %v", m["host"])
	}
	for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "X-Frame-Options": "DENY"} {
		if st.header.Get(k) != v {
			t.Errorf("header %s = %q, want %q", k, st.header.Get(k), v)
		}
	}
	if st.header.Get("X-Request-ID") == "" {
		t.Error("no correlation id header")
	}
	c.hdr["X-Request-ID"] = "client-supplied-id-123"
	if got := c.want(200, "GET", "/api/v1/system/status", nil).header.Get("X-Request-ID"); got != "client-supplied-id-123" {
		t.Errorf("valid request id not propagated: %q", got)
	}
	c.hdr["X-Request-ID"] = "bad id\twith spaces"
	if got := c.want(200, "GET", "/api/v1/system/status", nil).header.Get("X-Request-ID"); strings.Contains(got, " ") {
		t.Errorf("invalid request id echoed: %q", got)
	}
	delete(c.hdr, "X-Request-ID")
	nf := c.want(404, "GET", "/api/v1/nope", nil)
	if !strings.HasPrefix(nf.header.Get("Content-Type"), "application/problem+json") {
		t.Errorf("errors must be problem documents: %s", nf.header.Get("Content-Type"))
	}

	// Readiness follows the database: closing the pool must turn /readyz to 503 while /healthz stays 200.
	e.pool.Close()
	c.want(503, "GET", "/readyz", nil)
	c.want(200, "GET", "/healthz", nil)
}

func TestSecretsNeverReachLogs(t *testing.T) {
	e := newEnv(t, nil)
	c := e.setupAdmin()
	token := c.want(201, "POST", "/api/v1/auth/tokens", map[string]any{"name": "t"}).json(t)["token"].(string)
	c.do("POST", "/api/v1/auth/login", map[string]string{"email": "admin@example.com", "password": "a-wrong-password-attempt"})
	b := e.client()
	b.hdr["Authorization"] = "Bearer " + token
	b.want(200, "GET", "/api/v1/users", nil)
	u, _ := url.Parse(e.url)
	cookie := c.http.Jar.Cookies(u)[0].Value
	c.want(204, "POST", "/api/v1/auth/password", map[string]string{"current_password": adminPassword, "new_password": "Brand-new-passphrase-1"})

	logs := e.logs.String()
	if !strings.Contains(logs, `"msg":"http request"`) || !strings.Contains(logs, "correlation_id") {
		t.Fatalf("expected structured request logs with correlation ids, got: %.300s", logs)
	}
	for name, secret := range map[string]string{"password": adminPassword, "wrong password": "a-wrong-password-attempt",
		"new password": "Brand-new-passphrase-1", "api token": token, "session cookie": cookie, "csrf token": c.csrf,
		"setup token": setupToken, "db password": appPassword} {
		if strings.Contains(logs, secret) {
			t.Errorf("%s found in logs", name)
		}
	}
	var leaked int
	e.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_logs WHERE details::text LIKE '%' || $1 || '%' OR details::text LIKE '%' || $2 || '%'`,
		adminPassword, token).Scan(&leaked)
	if leaked != 0 {
		t.Error("secret found in audit log details")
	}
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line is not JSON: %s", line)
		}
	}
}

func TestMigrationsAreIdempotent(t *testing.T) {
	e := newEnv(t, nil)
	_ = e
	base := os.Getenv("WATCHTOWER_TEST_DATABASE_URL")
	ctx := context.Background()
	admin, _ := pgx.Connect(ctx, base)
	defer admin.Close(ctx)
	name := fmt.Sprintf("wt_mig_%d", time.Now().UnixNano())
	admin.Exec(ctx, "CREATE DATABASE "+name)
	defer admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
	u, _ := url.Parse(base)
	u.Path = "/" + name
	first, err := migrate.Run(ctx, u.String(), "watchtower_app", appPassword)
	if err != nil || len(first.Applied) == 0 {
		t.Fatalf("first run: %+v %v", first, err)
	}
	// Concurrent re-runs (several API replicas starting at once) must be safe no-ops.
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := migrate.Run(ctx, u.String(), "watchtower_app", appPassword)
			if err == nil && len(res.Applied) != 0 {
				err = fmt.Errorf("re-run applied %v", res.Applied)
			}
			errs[i] = err
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if _, err := migrate.Run(ctx, u.String(), "bad-role;drop", appPassword); err == nil {
		t.Error("invalid role name accepted")
	}
	if _, err := migrate.Run(ctx, u.String(), "watchtower_app", "pw'; DROP TABLE users; --"); err == nil {
		t.Error("unsafe password accepted")
	}
}

func TestProjectsScopeToolsCredentialsAndChannels(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	ctx := context.Background()

	// --- project validation: scope is checked on the server, whatever the client sends ---
	bad := []map[string]any{
		{"name": "", "targets": []map[string]any{{"value": "example.com"}}},
		{"name": "x", "targets": []map[string]any{}},
		{"name": "x", "targets": []map[string]any{{"value": "co.uk"}}},       // public suffix
		{"name": "x", "targets": []map[string]any{{"value": "10.0.0.0/8"}}},  // private, and far too large
		{"name": "x", "targets": []map[string]any{{"value": "203.0.0.0/8"}}}, // too large
		{"name": "x", "targets": []map[string]any{{"value": "127.0.0.1"}}},
		{"name": "x", "targets": []map[string]any{{"value": "example.com; rm -rf /"}}},
		{"name": "x", "targets": []map[string]any{{"value": "-oJ"}}},
		{"name": "x", "targets": []map[string]any{{"value": "example.com"}}, "scan_interval_seconds": 5},
		{"name": "x", "targets": []map[string]any{{"value": "example.com"}}, "max_intrusiveness": 4}, // level 4 does not exist
		{"name": "x", "targets": []map[string]any{{"value": "example.com"}}, "tools": map[string]bool{"masscan": true}},
		{"name": "x", "targets": []map[string]any{{"value": "example.com"}}, "timezone": "Mars/Olympus"},
		{"name": "x", "targets": []map[string]any{{"value": "example.com"}}, "exclusions": []string{"not valid!"}},
	}
	for _, b := range bad {
		if r := admin.do("POST", "/api/v1/projects", b); r.status != 422 {
			t.Errorf("project %v: status %d, want 422 (%s)", b, r.status, r.body)
		}
	}
	created := admin.want(201, "POST", "/api/v1/projects", map[string]any{
		"name": "Example Corp", "description": "Main estate", "tags": []string{"Prod", "prod", "external"}, "timezone": "Europe/Berlin",
		"scan_interval_seconds": 21600, "inactive_after_misses": 2,
		"targets": []map[string]any{{"value": "Example.COM."}, {"value": "api.partner.org", "include_subdomains": false},
			{"value": "203.0.113.77/24"}, {"value": "2001:db8:abcd::1"}, {"value": "example.com"}},
		"exclusions": []string{"*.legacy.example.com", "203.0.113.200"},
		"tools":      map[string]bool{"dnsx-bruteforce": false},
	}).json(t)
	pid := created["id"].(string)
	if created["slug"] != "example-corp" || len(created["targets"].([]any)) != 4 || len(created["tags"].([]any)) != 2 {
		t.Errorf("created project: %v", created)
	}
	types := map[string]string{}
	for _, x := range created["targets"].([]any) {
		m := x.(map[string]any)
		types[m["value"].(string)] = m["type"].(string)
	}
	for v, want := range map[string]string{"example.com": "root_domain", "api.partner.org": "subdomain", "203.0.113.0/24": "cidr", "2001:db8:abcd::1": "ip_address"} {
		if types[v] != want {
			t.Errorf("target %s: type %q, want %q (all: %v)", v, types[v], want, types)
		}
	}
	tl := created["tools"].(map[string]any)
	if tl["subfinder"] != true || tl["dnsx"] != true || tl["dnsx-bruteforce"] != false {
		t.Errorf("project tools: %v", tl)
	}
	if created["next_scan_at"] == nil {
		t.Error("a scheduled project must show its next scan time")
	}
	second := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Example Corp", "targets": []map[string]any{{"value": "example.org"}}}).json(t)
	if second["slug"] != "example-corp-2" || second["next_scan_at"] != nil || second["scan_interval_seconds"] != nil {
		t.Errorf("second project: %v", second)
	}
	// Scope changes are audited with what was added and removed.
	upd := map[string]any{"name": "Example Corp", "targets": []map[string]any{{"value": "example.com"}, {"value": "example.net"}}, "max_intrusiveness": 0}
	admin.want(200, "PUT", "/api/v1/projects/"+pid, upd)
	var details string
	e.pool.QueryRow(ctx, `SELECT details::text FROM audit_logs WHERE action='project.update' ORDER BY id DESC LIMIT 1`).Scan(&details)
	if !strings.Contains(details, "example.net") || !strings.Contains(details, "api.partner.org") {
		t.Errorf("scope change audit entry: %s", details)
	}
	lines := admin.want(200, "POST", "/api/v1/targets/validate", map[string]any{"lines": []string{"example.com", "# comment", "", "bad target!", "198.51.100.7"}}).json(t)["items"].([]any)
	if len(lines) != 3 || lines[0].(map[string]any)["ok"] != true || lines[1].(map[string]any)["ok"] != false || lines[2].(map[string]any)["type"] != "ip_address" {
		t.Errorf("target validation: %v", lines)
	}

	// --- scans: queueing, overlap prevention, cancel ---
	scan := admin.want(202, "POST", "/api/v1/projects/"+pid+"/scans", nil).json(t)
	admin.want(409, "POST", "/api/v1/projects/"+pid+"/scans", nil)
	sid := scan["id"].(string)
	got := admin.want(200, "GET", "/api/v1/scans/"+sid, nil).json(t)["scan"].(map[string]any)
	if got["state"] != "QUEUED" || got["progress"] != float64(0) || got["is_baseline"] != true {
		t.Errorf("queued scan: %v", got)
	}
	admin.want(202, "POST", "/api/v1/scans/"+sid+"/cancel", nil)
	admin.want(409, "POST", "/api/v1/scans/"+sid+"/cancel", nil)
	admin.want(202, "POST", "/api/v1/projects/"+pid+"/scans", nil) // possible again once the first ended
	admin.want(400, "GET", "/api/v1/scans?project_id=not-a-uuid", nil)

	// --- tools: settings are validated against the schema; there is no way to pass raw arguments ---
	toolsList := admin.want(200, "GET", "/api/v1/tools", nil).json(t)["items"].([]any)
	if len(toolsList) != 17 || toolsList[0].(map[string]any)["health"] != "unknown" {
		t.Errorf("tools: %d, first health %v (no worker is running in this test)", len(toolsList), toolsList[0].(map[string]any)["health"])
	}
	for _, cfg := range []map[string]any{{"threads": 99999}, {"extra_args": "--output /etc/cron.d/x"}, {"resolvers": []string{"8.8.8.8; id"}}, {"resolvers": []string{"-r"}}, {"rate_limit": "fast"}} {
		if r := admin.do("PATCH", "/api/v1/tools/dnsx", map[string]any{"config": cfg}); r.status != 422 {
			t.Errorf("tool config %v: status %d, want 422", cfg, r.status)
		}
	}
	admin.want(200, "PATCH", "/api/v1/tools/dnsx", map[string]any{"config": map[string]any{"threads": 10, "resolvers": []string{"192.0.2.53:53"}}})
	admin.want(200, "PATCH", "/api/v1/tools/subfinder", map[string]any{"enabled": false})
	admin.want(404, "PATCH", "/api/v1/tools/masscan", map[string]any{"enabled": true})
	admin.want(422, "PATCH", "/api/v1/tools/dnsx-bruteforce", map[string]any{"config": map[string]any{"threads": 5}})
	for _, it := range admin.want(200, "GET", "/api/v1/tools", nil).json(t)["items"].([]any) {
		m := it.(map[string]any)
		if m["id"] == "subfinder" && m["enabled"] != false {
			t.Error("subfinder should be disabled globally")
		}
		if m["id"] == "dnsx" && m["config"].(map[string]any)["threads"] != float64(10) {
			t.Errorf("dnsx config: %v", m["config"])
		}
	}

	// --- API credentials: write-only, encrypted at rest ---
	const apiKey = "sk-test-SECRET-KEY-0123456789"
	admin.want(422, "PUT", "/api/v1/credentials/shodan", map[string]any{"keys": []string{}})
	admin.want(422, "PUT", "/api/v1/credentials/shodan", map[string]any{"keys": []string{"has space in it"}})
	admin.want(404, "PUT", "/api/v1/credentials/Not_Valid", map[string]any{"keys": []string{apiKey}})
	admin.want(204, "PUT", "/api/v1/credentials/shodan", map[string]any{"keys": []string{apiKey, "second-key-abcdefgh"}})
	list := admin.want(200, "GET", "/api/v1/credentials", nil)
	if strings.Contains(string(list.body), "SECRET-KEY") || strings.Contains(string(list.body), "second-key") || !strings.Contains(string(list.body), `"key_count":2`) || !strings.Contains(string(list.body), "6789") {
		t.Errorf("credential listing must show metadata and a hint only: %s", list.body)
	}
	var raw []byte
	e.pool.QueryRow(ctx, `SELECT secret FROM credentials WHERE provider='shodan'`).Scan(&raw)
	if len(raw) < 60 || bytes.Contains(raw, []byte("SECRET-KEY")) {
		t.Errorf("credential is not encrypted in the database (%d bytes)", len(raw))
	}
	if pt, err := testBox.Open(raw, "credential:shodan"); err != nil || !strings.Contains(string(pt), apiKey) {
		t.Errorf("stored credential does not decrypt with the master key: %v", err)
	}
	if _, err := testBox.Open(raw, "credential:censys"); err == nil {
		t.Error("credential ciphertext is not bound to its provider")
	}
	admin.want(204, "DELETE", "/api/v1/credentials/shodan", nil)
	admin.want(404, "DELETE", "/api/v1/credentials/shodan", nil)

	// --- notification channels: destination validated, secret never returned ---
	for _, ch := range []map[string]any{
		{"kind": "mattermost", "name": "x", "secret": "http://chat.example.com/hooks/abc"},
		{"kind": "mattermost", "name": "x", "secret": "https://user:pw@chat.example.com/hooks/abc"},
		{"kind": "webhook", "name": "x", "secret": "file:///etc/passwd"},
		{"kind": "telegram", "name": "x", "secret": "123456789:TESTtestTESTtestTESTtestTESTtestTES", "config": map[string]any{"chat_id": "nope"}},
		{"kind": "telegram", "name": "x", "secret": "bad", "config": map[string]any{"chat_id": "-100123"}},
		{"kind": "mattermost", "name": "x", "secret": "https://chat.example.com/hooks/abc", "event_types": []string{"NOT_AN_EVENT"}},
		{"kind": "pager", "name": "x", "secret": "https://x.example.com"},
	} {
		if r := admin.do("POST", "/api/v1/notification-channels", ch); r.status != 422 {
			t.Errorf("channel %v: status %d, want 422", ch, r.status)
		}
	}
	const hook = "https://chat.example.com/hooks/SUPERSECRETHOOKID"
	ch := admin.want(201, "POST", "/api/v1/notification-channels", map[string]any{"kind": "mattermost", "name": "SecOps", "secret": hook,
		"event_types": []string{"ASSET_DISCOVERED", "IP_ADDRESS_CHANGED"}, "min_severity": "medium", "vuln_min_severity": "high", "project_id": pid})
	chID := ch.json(t)["id"].(string)
	tg := admin.want(201, "POST", "/api/v1/notification-channels", map[string]any{"kind": "telegram", "name": "TG",
		"secret": "123456789:TESTtestTESTtestTESTtestTESTtestTES", "config": map[string]any{"chat_id": "-1001234567890", "ignored": "x"}})
	all := admin.want(200, "GET", "/api/v1/notification-channels", nil)
	for _, leak := range []string{"SUPERSECRETHOOKID", "TESTtestTESTtest", "ignored"} {
		if strings.Contains(string(ch.body)+string(tg.body)+string(all.body), leak) {
			t.Errorf("channel responses leak %q", leak)
		}
	}
	if !strings.Contains(string(all.body), "chat.example.com/••••") || !strings.Contains(string(all.body), "bot 123456789 ••••") {
		t.Errorf("channel hints missing: %s", all.body)
	}
	// --- Telegram subscribers: who started the bot, approval, and who a delivery went to ---
	const botB = "987654321:BOTBbotbBOTBbotbBOTBbotbBOTBbotbBOT"
	admin.want(422, "POST", "/api/v1/notification-channels", map[string]any{"kind": "telegram", "name": "Subs", "secret": botB, "config": map[string]any{}})
	subCh := admin.want(201, "POST", "/api/v1/notification-channels", map[string]any{"kind": "telegram", "name": "Subs", "secret": botB,
		"config": map[string]any{"subscribers": true, "auto_approve": "yes"}}).json(t)
	subID := subCh["id"].(string)
	if cfg := subCh["config"].(map[string]any); cfg["subscribers"] != true || cfg["auto_approve"] != nil || subCh["telegram"] == nil {
		t.Errorf("subscriber channel: %v", subCh)
	}
	// One bot's updates can be read by one channel only.
	admin.want(422, "POST", "/api/v1/notification-channels", map[string]any{"kind": "telegram", "name": "Subs 2", "secret": botB, "config": map[string]any{"subscribers": true}})
	sameBot := admin.want(201, "POST", "/api/v1/notification-channels", map[string]any{"kind": "telegram", "name": "Same bot", "secret": botB,
		"config": map[string]any{"chat_id": "-5"}}).json(t)["id"].(string)
	admin.want(422, "PUT", "/api/v1/notification-channels/"+sameBot, map[string]any{"name": "Same bot", "config": map[string]any{"chat_id": "-5", "subscribers": true}})
	admin.want(200, "PUT", "/api/v1/notification-channels/"+sameBot, map[string]any{"name": "Same bot", "config": map[string]any{"chat_id": "-6"}})
	// Subscribers are recorded by a worker; here they are put in place directly.
	if _, err := e.pool.Exec(ctx, `INSERT INTO telegram_subscribers (channel_id, chat_id, chat_type, username, display_name, status) VALUES
		($1, 4242, 'private', 'ada', 'Ada <b>L</b>', 'pending'), ($1, 5151, 'private', '', 'Bob', 'stopped')`, subID); err != nil {
		t.Fatal(err)
	}
	subsURL := "/api/v1/notification-channels/" + subID + "/subscribers"
	subs := admin.want(200, "GET", subsURL, nil).json(t)["items"].([]any)
	if first := subs[0].(map[string]any); len(subs) != 2 || first["chat_id"] != "4242" || first["status"] != "pending" || first["display_name"] != "Ada <b>L</b>" {
		t.Errorf("subscribers: %v", subs)
	}
	if ap := admin.want(200, "PATCH", subsURL+"/4242", map[string]any{"status": "active"}).json(t); ap["status"] != "active" || ap["decided_at"] == nil {
		t.Errorf("approval: %v", ap)
	}
	admin.want(200, "PATCH", subsURL+"/4242", map[string]any{"status": "active"})
	if n := e.auditCount("notification_channel.subscriber_approve", "success"); n != 1 {
		t.Errorf("approval audited %d times, want once", n)
	}
	// Someone who stopped the bot cannot be switched on from the web interface, only taken off the list.
	admin.want(409, "PATCH", subsURL+"/5151", map[string]any{"status": "active"})
	admin.want(200, "PATCH", subsURL+"/5151", map[string]any{"status": "removed"})
	admin.want(422, "PATCH", subsURL+"/4242", map[string]any{"status": "pending"})
	admin.want(404, "PATCH", subsURL+"/999", map[string]any{"status": "active"})
	admin.want(404, "PATCH", subsURL+"/abc", map[string]any{"status": "active"})
	admin.want(404, "GET", "/api/v1/notification-channels/"+chID+"/subscribers", nil)
	for _, it := range admin.want(200, "GET", "/api/v1/notification-channels", nil).json(t)["items"].([]any) {
		if c := it.(map[string]any); c["id"] == subID {
			if tgm := c["telegram"].(map[string]any); tgm["active_subscribers"] != float64(1) || tgm["pending_subscribers"] != float64(0) {
				t.Errorf("subscriber counts: %v", tgm)
			}
		}
	}
	subTest := admin.want(202, "POST", "/api/v1/notification-channels/"+subID+"/test", nil).json(t)["delivery_id"].(string)
	if _, err := e.pool.Exec(ctx, `INSERT INTO notification_delivery_recipients (delivery_id, chat_id, label, state, response_code, error) VALUES
		($1, '4242', 'Ada @ada', 'DELIVERED', 200, ''), ($1, '5151', 'Bob', 'FAILED', 403, 'blocked')`, subTest); err != nil {
		t.Fatal(err)
	}
	if dd := admin.want(200, "GET", "/api/v1/notification-deliveries/"+subTest, nil).json(t); len(dd["recipients"].([]any)) != 2 ||
		dd["recipients_delivered"] != float64(1) || dd["recipients_failed"] != float64(1) {
		t.Errorf("delivery recipients: %v", dd)
	}
	for _, it := range admin.want(200, "GET", "/api/v1/notification-deliveries", nil).json(t)["items"].([]any) {
		if d := it.(map[string]any); d["id"] == subTest && d["recipients_delivered"] != float64(1) {
			t.Errorf("recipient counts in the list: %v", d)
		}
	}
	// Updating without a secret keeps the stored one.
	admin.want(200, "PUT", "/api/v1/notification-channels/"+chID, map[string]any{"name": "SecOps renamed", "min_severity": "low"})
	// The vulnerability threshold was stored, survives an update that does not mention it, and is validated.
	var vmin string
	e.pool.QueryRow(ctx, `SELECT vuln_min_severity FROM notification_channels WHERE id=$1`, chID).Scan(&vmin)
	if vmin != "high" {
		t.Errorf("vuln_min_severity = %q, want high", vmin)
	}
	admin.want(422, "PUT", "/api/v1/notification-channels/"+chID, map[string]any{"name": "SecOps renamed", "vuln_min_severity": "severe"})
	admin.want(200, "PUT", "/api/v1/notification-channels/"+chID, map[string]any{"name": "SecOps renamed", "min_severity": "low", "vuln_min_severity": "off"})
	admin.want(200, "GET", "/api/v1/vulnerabilities?status=open&severity=high", nil)
	admin.want(400, "GET", "/api/v1/vulnerabilities?severity=severe", nil)
	for _, bad := range []string{"abc", "200 OR 1=1", "2(", "[0-", "d", "\\\\w", "200;drop", strings.Repeat("1", 61)} {
		admin.want(400, "GET", "/api/v1/assets?http_status="+url.QueryEscape(bad), nil)
	}
	for _, good := range []string{"30[12]", "200|404", "5\\d\\d", "4..", "^2", "(2|3)xx"} {
		admin.want(200, "GET", "/api/v1/assets?http_status="+url.QueryEscape(good), nil)
	}
	// Nuclei management and the project report answer on an installation that never ran a check.
	ns := admin.want(200, "GET", "/api/v1/nuclei", nil).json(t)
	if ns["pinned_version"] != "3.11.1" || ns["policy"].(map[string]any)["allow_intrusive"] != false {
		t.Errorf("nuclei status: %v", ns)
	}
	admin.want(200, "GET", "/api/v1/nuclei/templates?severity=critical&q=cve", nil)
	admin.want(400, "GET", "/api/v1/nuclei/templates?severity=severe", nil)
	admin.want(202, "POST", "/api/v1/nuclei/update", nil)
	rp := admin.want(200, "GET", "/api/v1/projects/"+pid+"/vulnerability-report", nil).json(t)
	if rp["enabled"] != false || rp["hosts"] == nil || rp["coverage"] == nil {
		t.Errorf("report: %v", rp)
	}
	if md := admin.want(200, "GET", "/api/v1/projects/"+pid+"/vulnerability-report?format=md", nil); !strings.Contains(string(md.body), "# Vulnerability assessment report") {
		t.Errorf("markdown report: %s", md.body)
	}
	admin.want(404, "GET", "/api/v1/vulnerabilities/0190a000-0000-7000-8000-000000000001", nil)
	// Deleting a project needs its name, and takes everything it owns with it.
	dp := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Throwaway", "targets": []map[string]any{{"value": "throwaway.example"}}}).json(t)
	dpid := dp["id"].(string)
	admin.want(422, "DELETE", "/api/v1/projects/"+dpid, map[string]any{"confirm_name": "wrong"})
	admin.want(202, "POST", "/api/v1/projects/"+dpid+"/scans", nil)
	admin.want(409, "DELETE", "/api/v1/projects/"+dpid, map[string]any{"confirm_name": "Throwaway"})
	if _, err := e.pool.Exec(ctx, `UPDATE scans SET state='CANCELLED', finished_at=now() WHERE project_id=$1`, dpid); err != nil {
		t.Fatal(err)
	}
	admin.want(204, "DELETE", "/api/v1/projects/"+dpid, map[string]any{"confirm_name": "Throwaway"})
	admin.want(404, "GET", "/api/v1/projects/"+dpid, nil)
	var left int
	e.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM targets WHERE project_id=$1)+(SELECT count(*) FROM scans WHERE project_id=$1)+(SELECT count(*) FROM assets WHERE project_id=$1)`, dpid).Scan(&left)
	if left != 0 {
		t.Errorf("%d rows of a deleted project are left", left)
	}
	// A project policy is validated; disruptive templates cannot be allowed per project.
	admin.want(422, "PUT", "/api/v1/projects/"+pid, map[string]any{"name": "Example Corp", "targets": []map[string]any{{"value": "example.com"}}, "vuln_policy": map[string]any{"allow_intrusive": true}})
	admin.want(422, "PUT", "/api/v1/projects/"+pid, map[string]any{"name": "Example Corp", "targets": []map[string]any{{"value": "example.com"}}, "vuln_policy": map[string]any{"severities": []string{"catastrophic"}}})
	admin.want(422, "PUT", "/api/v1/projects/"+pid, map[string]any{"name": "Example Corp", "targets": []map[string]any{{"value": "example.com"}}, "vuln_policy": map[string]any{"exclude_tags": []string{"-etags evil"}}})
	admin.want(200, "GET", "/api/v1/assets?http_status=404", nil)
	admin.want(200, "GET", "/api/v1/assets?http_status=5xx", nil)
	var sec []byte
	e.pool.QueryRow(ctx, `SELECT secret FROM notification_channels WHERE id=$1`, chID).Scan(&sec)
	if pt, err := testBox.Open(sec, "channel:"+chID); err != nil || string(pt) != hook || bytes.Contains(sec, []byte("SUPERSECRET")) {
		t.Errorf("channel secret must stay encrypted and unchanged: %v", err)
	}
	test := admin.want(202, "POST", "/api/v1/notification-channels/"+chID+"/test", nil).json(t)
	d := admin.want(200, "GET", "/api/v1/notification-deliveries/"+test["delivery_id"].(string), nil).json(t)
	if d["state"] != "PENDING" || d["kind"] != "test" {
		t.Errorf("test delivery is queued for a worker, not sent by the API: %v", d)
	}
	admin.want(204, "DELETE", "/api/v1/notification-channels/"+chID, nil)
	admin.want(404, "DELETE", "/api/v1/notification-channels/"+chID, nil)

	// --- assets: filters are validated, LIKE wildcards are literal, CSV export is formula-safe ---
	for _, v := range []string{"=cmd|' /C calc'!A0", "+SUM(1+1)", "@evil", "normal.example.com", "a_b.example.com", "axb.example.com"} {
		if _, err := e.pool.Exec(ctx, `INSERT INTO assets (id, project_id, type, value, scope_status) VALUES (gen_random_uuid(), $1, 'subdomain', $2, 'in_scope')`, pid, v); err != nil {
			t.Fatal(err)
		}
	}
	csv := admin.want(200, "GET", "/api/v1/assets/export?project_id="+pid, nil)
	if !strings.HasPrefix(csv.header.Get("Content-Type"), "text/csv") {
		t.Errorf("export content type: %s", csv.header.Get("Content-Type"))
	}
	for _, line := range strings.Split(string(csv.body), "\n") {
		for _, cell := range strings.Split(line, ",") {
			cell = strings.Trim(cell, `"`)
			if cell != "" && strings.ContainsAny(cell[:1], "=+@") {
				t.Errorf("CSV cell starts with a formula character: %q", cell)
			}
		}
	}
	if !strings.Contains(string(csv.body), "'=cmd") {
		t.Errorf("formula cells must be neutralised with a leading apostrophe: %s", csv.body)
	}
	found := admin.want(200, "GET", "/api/v1/assets?project_id="+pid+"&q=a_b", nil).json(t)
	if found["total"] != float64(1) {
		t.Errorf("underscore in search must match literally, got total %v", found["total"])
	}
	if admin.want(200, "GET", "/api/v1/assets?q=%25", nil).json(t)["total"] != float64(0) {
		t.Error("percent sign in search must match literally")
	}
	for _, q := range []string{"type=weapon", "status=deleted", "project_id=1%20OR%201=1", "limit=100000", "tool=masscan", "new_within_hours=-1",
		"port=0", "port=70000", "port=abc", "cdn=maybe", "http=sideways", "service=%27%3B%20DROP%20TABLE%20assets%3B--"} {
		admin.want(400, "GET", "/api/v1/assets?"+q, nil)
	}
	// --- promoting a discovered third-party name into scope is explicit, validated and audited ---
	ins := func(typ, value, scopeStatus string) string {
		var id string
		if err := e.pool.QueryRow(ctx, `INSERT INTO assets (id, project_id, type, value, scope_status) VALUES (gen_random_uuid(), $1, $2, $3, $4) RETURNING id::text`, pid, typ, value, scopeStatus).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	third := ins("subdomain", "c12.customer.hosting-provider.net", "out_of_scope")
	e.pool.Exec(ctx, `UPDATE scans SET state='COMPLETED', finished_at=now() WHERE state IN ('QUEUED','RUNNING')`)
	res := admin.want(200, "POST", "/api/v1/assets/"+third+"/promote", nil).json(t)
	if res["target"] != "c12.customer.hosting-provider.net" || res["scan_started"] != true {
		t.Errorf("promote: %v", res)
	}
	var incl bool
	var typ, sc string
	e.pool.QueryRow(ctx, `SELECT type, include_subdomains FROM targets WHERE project_id=$1 AND value='c12.customer.hosting-provider.net'`, pid).Scan(&typ, &incl)
	e.pool.QueryRow(ctx, `SELECT scope_status FROM assets WHERE id=$1`, third).Scan(&sc)
	if typ != "subdomain" || incl || sc != "in_scope" {
		t.Errorf("promoted target: type=%q include_subdomains=%v asset scope=%q (must be that name only)", typ, incl, sc)
	}
	if e.auditCount("scope.promote", "success") != 1 {
		t.Error("scope promotion not audited")
	}
	admin.want(409, "POST", "/api/v1/assets/"+third+"/promote", nil) // already in scope
	admin.want(409, "POST", "/api/v1/assets/"+ins("subdomain", "x.legacy-excluded.example.net", "excluded")+"/promote", nil)
	admin.want(422, "POST", "/api/v1/assets/"+ins("ip_address", "198.51.100.77", "out_of_scope")+"/promote", nil)
	// The name is a target already (added in the project form) while its asset is still out of scope:
	// promoting it is not an error. It used to answer 500, because the duplicate ended the transaction.
	if _, err := e.pool.Exec(ctx, `INSERT INTO targets (id, project_id, type, value, include_subdomains) VALUES (gen_random_uuid(), $1, 'subdomain', 'dup.customer.hosting-provider.net', false)`, pid); err != nil {
		t.Fatal(err)
	}
	e.pool.Exec(ctx, `UPDATE scans SET state='COMPLETED', finished_at=now() WHERE state IN ('QUEUED','RUNNING')`)
	admin.want(200, "POST", "/api/v1/assets/"+ins("subdomain", "dup.customer.hosting-provider.net", "out_of_scope")+"/promote", nil)
	admin.want(422, "POST", "/api/v1/assets/"+ins("subdomain", "co.uk", "out_of_scope")+"/promote", nil) // a public suffix can never be a target
	admin.want(404, "POST", "/api/v1/assets/00000000-0000-7000-8000-000000000000/promote", nil)
	// A second promotion while that scan is still queued adds the target but does not stack a scan.
	second2 := admin.want(200, "POST", "/api/v1/assets/"+ins("subdomain", "track.mail-provider.org", "out_of_scope")+"/promote", nil).json(t)
	if second2["scan_started"] != false {
		t.Errorf("a scan was stacked behind an active one: %v", second2)
	}

	dash := admin.want(200, "GET", "/api/v1/dashboard", nil).json(t)
	if dash["projects"].(map[string]any)["total"] != float64(2) || dash["workers"].(map[string]any)["alive"] != float64(0) {
		t.Errorf("dashboard: %v %v", dash["projects"], dash["workers"])
	}
}

func TestAlerts(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	ctx := context.Background()
	pid := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Alerting", "targets": []map[string]any{{"value": "alerts.example"}}}).json(t)["id"].(string)
	other := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Other", "targets": []map[string]any{{"value": "other.example"}}}).json(t)["id"].(string)
	add := func(project, typ, sev, summary, prev, cur string, baseline bool, age string) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, `INSERT INTO events (id, project_id, type, severity, summary, previous, current, source, baseline, dedup_key, occurred_at)
			VALUES (gen_random_uuid(), $1, $2, $3, $4, $5::jsonb, $6::jsonb, '{}', $7, md5(random()::text), now() - $8::interval)`,
			project, typ, sev, summary, prev, cur, baseline, age); err != nil {
			t.Fatal(err)
		}
	}
	add(pid, "PORT_OPENED", "medium", "Port 8443 is now open on api.alerts.example", `{"ports":[443]}`, `{"ports":[443,8443]}`, false, "1 hour")
	add(pid, "IP_ADDRESS_CHANGED", "medium", "api.alerts.example now resolves to 192.0.2.9, 192.0.2.1 (was 192.0.2.1)", `{"addresses":["192.0.2.1"]}`, `{"addresses":["192.0.2.1","192.0.2.9"]}`, false, "2 hours")
	// An address that only went away is a change, not a new address.
	add(pid, "IP_ADDRESS_CHANGED", "medium", "www.alerts.example now resolves to 192.0.2.1 (was 192.0.2.1, 192.0.2.2)", `{"addresses":["192.0.2.1","192.0.2.2"]}`, `{"addresses":["192.0.2.1"]}`, false, "2 hours")
	add(pid, "VULNERABILITY_FOUND", "high", "[high] Exposed panel on https://api.alerts.example", `{}`, `{}`, false, "3 days")
	add(pid, "HTTP_STATUS_CHANGED", "low", "api.alerts.example now returns HTTP 403 (was 200)", `{"status":200}`, `{"status":403}`, false, "10 days")
	add(pid, "ASSET_DISCOVERED", "medium", "New subdomain new.alerts.example — found by crtsh", `{}`, `{}`, false, "1 hour")
	// From the first scan, and of a type that is not an alert: neither is listed.
	add(pid, "ASSET_DISCOVERED", "medium", "New subdomain first.alerts.example — found by crtsh", `{}`, `{}`, true, "20 days")
	add(pid, "PORT_OPENED", "medium", "Port 22 is now open on first.alerts.example", `{}`, `{}`, true, "20 days")
	add(pid, "DNS_RECORD_ADDED", "low", "New DNS record: api.alerts.example A 192.0.2.9", `{}`, `{}`, false, "1 hour")
	add(other, "PORT_OPENED", "medium", "Port 25 is now open on mail.other.example", `{}`, `{}`, false, "1 hour")

	type alert struct{ Kind, Type, Summary, Severity, ProjectName string }
	type count struct {
		Kind                     string
		LastDay, LastWeek, Total int
	}
	get := func(c *client, path string) ([]alert, map[string]count, string) {
		t.Helper()
		var out struct {
			Items []struct {
				ID, Kind, Type, Summary, Severity string
				ProjectName                       string `json:"project_name"`
			} `json:"items"`
			Next   *string `json:"next_cursor"`
			Counts []struct {
				Kind     string `json:"kind"`
				LastDay  int    `json:"last_day"`
				LastWeek int    `json:"last_week"`
				Total    int    `json:"total"`
			} `json:"counts"`
		}
		if err := json.Unmarshal(c.want(200, "GET", path, nil).body, &out); err != nil {
			t.Fatal(err)
		}
		var items []alert
		for _, i := range out.Items {
			items = append(items, alert{i.Kind, i.Type, i.Summary, i.Severity, i.ProjectName})
		}
		counts := map[string]count{}
		for _, c := range out.Counts {
			counts[c.Kind] = count{c.Kind, c.LastDay, c.LastWeek, c.Total}
		}
		next := ""
		if out.Next != nil {
			next = *out.Next
		}
		return items, counts, next
	}
	items, counts, _ := get(admin, "/api/v1/alerts?project_id="+pid)
	kinds := map[string]int{}
	for _, a := range items {
		kinds[a.Kind]++
		if a.ProjectName != "Alerting" || strings.Contains(a.Summary, "first.alerts.example") || strings.Contains(a.Summary, "www.alerts.example") || a.Type == "DNS_RECORD_ADDED" {
			t.Errorf("not an alert of this project: %+v", a)
		}
	}
	if len(items) != 5 || kinds["new_port"] != 1 || kinds["new_ip"] != 1 || kinds["new_vulnerability"] != 1 || kinds["http_status"] != 1 || kinds["new_subdomain"] != 1 {
		t.Errorf("alerts: %d %v", len(items), kinds)
	}
	want := map[string]count{"new_port": {"new_port", 1, 1, 1}, "new_ip": {"new_ip", 1, 1, 1}, "new_vulnerability": {"new_vulnerability", 0, 1, 1},
		"http_status": {"http_status", 0, 0, 1}, "new_subdomain": {"new_subdomain", 1, 1, 1}}
	for k, w := range want {
		if counts[k] != w {
			t.Errorf("count of %s = %+v, want %+v", k, counts[k], w)
		}
	}
	// One kind; the counts still cover every kind.
	items, counts, _ = get(admin, "/api/v1/alerts?project_id="+pid+"&kind=http_status")
	if len(items) != 1 || items[0].Kind != "http_status" || items[0].Severity != "low" || counts["new_port"].Total != 1 {
		t.Errorf("kind filter: %+v %+v", items, counts)
	}
	// All projects, page by page, without repeats.
	seen := map[string]bool{}
	path := "/api/v1/alerts?limit=2"
	for pages := 0; pages < 10; pages++ {
		page, c, next := get(admin, path)
		for _, a := range page {
			if seen[a.Summary] {
				t.Errorf("listed twice: %s", a.Summary)
			}
			seen[a.Summary] = true
		}
		if c["new_port"].Total != 2 {
			t.Errorf("ports over all projects: %+v", c["new_port"])
		}
		if next == "" {
			break
		}
		path = "/api/v1/alerts?limit=2&before=" + next
	}
	if len(seen) != 6 || !seen["Port 25 is now open on mail.other.example"] {
		t.Errorf("all projects: %d alerts %v", len(seen), seen)
	}
	// --- closing an alert, the history of closed alerts, and reopening ---
	var listed struct {
		Items []struct {
			ID, Kind, Summary string
			ClosedAt          *time.Time `json:"closed_at"`
			ClosedBy          string     `json:"closed_by"`
			CloseReason       string     `json:"close_reason"`
		} `json:"items"`
		Open   int `json:"open"`
		Closed int `json:"closed"`
		Counts []struct {
			Kind          string
			Total, Closed int
		} `json:"counts"`
	}
	load := func(path string) {
		t.Helper()
		listed.Items, listed.Counts = nil, nil
		if err := json.Unmarshal(admin.want(200, "GET", path, nil).body, &listed); err != nil {
			t.Fatal(err)
		}
	}
	load("/api/v1/alerts?project_id=" + pid + "&kind=new_port")
	if len(listed.Items) != 1 || listed.Open != 5 || listed.Closed != 0 || listed.Items[0].ClosedAt != nil {
		t.Fatalf("before closing: %+v", listed)
	}
	portAlert := listed.Items[0].ID
	for _, bad := range []string{"", "  ", "ok", strings.Repeat("x", 501)} {
		if r := admin.do("POST", "/api/v1/alerts/"+portAlert+"/close", map[string]string{"reason": bad}); r.status != 422 {
			t.Errorf("reason %q: status %d, want 422", bad, r.status)
		}
	}
	admin.want(200, "POST", "/api/v1/alerts/"+portAlert+"/close", map[string]string{"reason": "  Expected: the new admin port was opened on purpose.  "})
	admin.want(409, "POST", "/api/v1/alerts/"+portAlert+"/close", map[string]string{"reason": "again, a second time"})
	load("/api/v1/alerts?project_id=" + pid)
	if len(listed.Items) != 4 || listed.Open != 4 || listed.Closed != 1 {
		t.Errorf("open alerts after closing one: %d items, open %d, closed %d", len(listed.Items), listed.Open, listed.Closed)
	}
	for _, c := range listed.Counts {
		if c.Kind == "new_port" && (c.Total != 0 || c.Closed != 1) {
			t.Errorf("port count after closing: %+v", c)
		}
	}
	load("/api/v1/alerts?project_id=" + pid + "&state=closed")
	if len(listed.Items) != 1 || listed.Items[0].ID != portAlert || listed.Items[0].ClosedAt == nil ||
		listed.Items[0].CloseReason != "Expected: the new admin port was opened on purpose." || listed.Items[0].ClosedBy == "" {
		t.Errorf("history of closed alerts: %+v", listed.Items)
	}
	if e.auditCount("alert.close", "success") != 1 {
		t.Error("closing an alert is not in the audit log")
	}
	// Things that are not alerts cannot be closed: an event of another type, one from a first scan, an unknown id.
	var notAlert, baselineID string
	if err := e.pool.QueryRow(ctx, `SELECT id::text FROM events WHERE type='DNS_RECORD_ADDED' LIMIT 1`).Scan(&notAlert); err != nil {
		t.Fatal(err)
	}
	if err := e.pool.QueryRow(ctx, `SELECT id::text FROM events WHERE baseline AND type='PORT_OPENED' LIMIT 1`).Scan(&baselineID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{notAlert, baselineID, "018f0000-0000-7000-8000-000000000000", "nonsense"} {
		admin.want(404, "POST", "/api/v1/alerts/"+id+"/close", map[string]string{"reason": "not an alert"})
	}
	// Reopening puts it back among the open alerts.
	admin.want(200, "POST", "/api/v1/alerts/"+portAlert+"/reopen", nil)
	admin.want(409, "POST", "/api/v1/alerts/"+portAlert+"/reopen", nil)
	load("/api/v1/alerts?project_id=" + pid)
	if len(listed.Items) != 5 || listed.Open != 5 || listed.Closed != 0 || e.auditCount("alert.reopen", "success") != 1 {
		t.Errorf("after reopening: %d items, open %d, closed %d", len(listed.Items), listed.Open, listed.Closed)
	}
	admin.want(400, "GET", "/api/v1/alerts?state=archived", nil)
	e.client().want(401, "POST", "/api/v1/alerts/"+portAlert+"/close", map[string]string{"reason": "no login"})
	admin.want(400, "GET", "/api/v1/alerts?kind=everything", nil)
	admin.want(400, "GET", "/api/v1/alerts?project_id=not-a-uuid", nil)
	e.client().want(401, "GET", "/api/v1/alerts", nil)
}

func TestWorkerSettings(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	ctx := context.Background()
	type item struct {
		Key       string `json:"key"`
		Min       int    `json:"min"`
		Max       int    `json:"max"`
		Default   int    `json:"default"`
		Value     *int   `json:"value"`
		Effective int    `json:"effective"`
	}
	read := func(body []byte) map[string]item {
		t.Helper()
		var out struct {
			Items     []item     `json:"items"`
			UpdatedAt *time.Time `json:"updated_at"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		m := map[string]item{}
		for _, i := range out.Items {
			m[i.Key] = i
		}
		return m
	}
	// Nothing set: every value is the deployment's own.
	got := read(admin.want(200, "GET", "/api/v1/workers/settings", nil).body)
	if len(got) != 6 {
		t.Fatalf("settings: %v", got)
	}
	for k, i := range got {
		if i.Value != nil || i.Effective != i.Default || i.Max <= i.Min {
			t.Errorf("%s before any change: %+v", k, i)
		}
	}
	if d := got["cluster_max_running_scans"].Default; d != 4 || got["scan_timeout_minutes"].Default != 150 || got["tool_timeout_minutes"].Default != 15 {
		t.Errorf("defaults: %+v", got)
	}
	pid := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Limits", "targets": []map[string]any{{"value": "limits.example"}}}).json(t)["id"].(string)
	timeoutOf := func() int {
		t.Helper()
		admin.want(202, "POST", "/api/v1/projects/"+pid+"/scans", nil)
		var n int
		if err := e.pool.QueryRow(ctx, `SELECT timeout_seconds FROM scans WHERE project_id=$1 ORDER BY id DESC LIMIT 1`, pid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if _, err := e.pool.Exec(ctx, `UPDATE scans SET state='CANCELLED', finished_at=now() WHERE project_id=$1`, pid); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := timeoutOf()

	full := func(over map[string]any) map[string]any {
		m := map[string]any{"max_concurrent_scans": nil, "cluster_max_running_scans": nil, "max_tools_per_scan": nil,
			"max_hosts_per_scan": nil, "tool_timeout_minutes": nil, "scan_timeout_minutes": nil}
		for k, v := range over {
			m[k] = v
		}
		return m
	}
	// Out of range, not a whole number, a missing setting, an unknown one: nothing is stored.
	for _, bad := range []map[string]any{
		full(map[string]any{"max_concurrent_scans": 17}),
		full(map[string]any{"cluster_max_running_scans": 0}),
		full(map[string]any{"max_tools_per_scan": 2.5}),
		full(map[string]any{"scan_timeout_minutes": "90"}),
		full(map[string]any{"max_hosts_per_scan": 99}),
		full(map[string]any{"cpu_limit": 4}),
		{"max_concurrent_scans": 1},
	} {
		if r := admin.do("PUT", "/api/v1/workers/settings", bad); r.status != 422 {
			t.Errorf("settings %v: status %d, want 422 (%s)", bad, r.status, r.body)
		}
	}
	if got := read(admin.want(200, "GET", "/api/v1/workers/settings", nil).body); got["max_concurrent_scans"].Value != nil {
		t.Errorf("a rejected change was stored: %+v", got)
	}

	got = read(admin.want(200, "PUT", "/api/v1/workers/settings", full(map[string]any{"max_concurrent_scans": 3, "cluster_max_running_scans": 7,
		"max_tools_per_scan": 1, "scan_timeout_minutes": 210})).body)
	if v := got["max_concurrent_scans"]; v.Value == nil || *v.Value != 3 || v.Effective != 3 {
		t.Errorf("scans per worker: %+v", v)
	}
	if v := got["scan_timeout_minutes"]; v.Value == nil || *v.Value != 210 || v.Effective != 210 || v.Default != 150 {
		t.Errorf("scan time limit: %+v", v)
	}
	if v := got["tool_timeout_minutes"]; v.Value != nil || v.Effective != 15 {
		t.Errorf("a setting left empty keeps the default: %+v", v)
	}
	// The change reaches what uses it: new scans get the new time limit, the Workers page the new cap.
	if after := timeoutOf(); after-before != 60*60 {
		t.Errorf("scan time limit: %d s before, %d s after; want one hour more", before, after)
	}
	if c := admin.want(200, "GET", "/api/v1/workers", nil).json(t)["cluster_max_running_scans"]; c != float64(7) {
		t.Errorf("cluster cap on the Workers page: %v", c)
	}
	if e.auditCount("worker.settings.update", "success") != 1 {
		t.Error("the change is not in the audit log")
	}
	// 0 is a value of its own for scans per worker (automatic), and empty goes back to the default.
	got = read(admin.want(200, "PUT", "/api/v1/workers/settings", full(map[string]any{"max_concurrent_scans": 0})).body)
	if v := got["max_concurrent_scans"]; v.Value == nil || *v.Value != 0 {
		t.Errorf("automatic: %+v", v)
	}
	if v := got["scan_timeout_minutes"]; v.Value != nil || v.Effective != 150 {
		t.Errorf("back to the default: %+v", v)
	}
	if again := timeoutOf(); again != before {
		t.Errorf("scan time limit after going back to the default: %d, want %d", again, before)
	}
	e.client().want(401, "GET", "/api/v1/workers/settings", nil)
	e.client().want(401, "PUT", "/api/v1/workers/settings", full(nil))
}

func TestNewSubdomainsChartLeavesOutTheFirstScan(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	ctx := context.Background()
	pid := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Growth", "targets": []map[string]any{{"value": "growth.example"}}}).json(t)["id"].(string)
	scan := func(baseline bool) string {
		t.Helper()
		var id string
		if err := e.pool.QueryRow(ctx, `INSERT INTO scans (id, project_id, trigger, state, is_baseline, timeout_seconds, max_attempts, finished_at)
			VALUES (gen_random_uuid(), $1, 'manual', 'COMPLETED', $2, 60, 1, now()) RETURNING id::text`, pid, baseline).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	asset := func(host string, firstScan *string, typ string) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, `INSERT INTO assets (id, project_id, type, value, root_domain, scope_status, first_scan_id)
			VALUES (gen_random_uuid(), $1, $2, $3, 'growth.example', 'in_scope', $4::uuid)`, pid, typ, host, firstScan); err != nil {
			t.Fatal(err)
		}
	}
	first, later := scan(true), scan(false)
	// Found by the project's first scan: the starting point, not something new.
	for _, h := range []string{"www", "mail", "api"} {
		asset(h+".growth.example", &first, "subdomain")
	}
	// Found afterwards: new.
	asset("new1.growth.example", &later, "subdomain")
	asset("new2.growth.example", &later, "subdomain")
	asset("203.0.113.7", &later, "ip_address") // not a subdomain
	// A second project with one new name the same day: the day says whose the new names are.
	pid2 := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Second", "targets": []map[string]any{{"value": "second.example"}}}).json(t)["id"].(string)
	var later2 string
	if err := e.pool.QueryRow(ctx, `INSERT INTO scans (id, project_id, trigger, state, is_baseline, timeout_seconds, max_attempts, finished_at)
		VALUES (gen_random_uuid(), $1, 'manual', 'COMPLETED', false, 60, 1, now()) RETURNING id::text`, pid2).Scan(&later2); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `INSERT INTO assets (id, project_id, type, value, root_domain, scope_status, first_scan_id)
		VALUES (gen_random_uuid(), $1, 'subdomain', 'x.second.example', 'second.example', 'in_scope', $2::uuid)`, pid2, later2); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Growth []struct {
			Day      string `json:"day"`
			Total    int    `json:"total"`
			Projects []struct {
				Name  string `json:"name"`
				Total int    `json:"total"`
			} `json:"projects"`
		} `json:"asset_growth"`
	}
	if err := json.Unmarshal(admin.want(200, "GET", "/api/v1/dashboard", nil).body, &out); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, g := range out.Growth {
		total += g.Total
	}
	if len(out.Growth) != 1 || total != 3 || out.Growth[0].Day != time.Now().UTC().Format("2006-01-02") {
		t.Fatalf("new subdomains per day = %+v; want the 3 found after the first scans, today", out.Growth)
	}
	// Newly open ports are counted the same way, from the "port opened" events; a host's first port scan raises none.
	for i, baseline := range []bool{false, false, true} {
		if _, err := e.pool.Exec(ctx, `INSERT INTO events (id, project_id, type, severity, summary, previous, current, source, baseline, dedup_key)
			VALUES (gen_random_uuid(), $1, 'PORT_OPENED', 'medium', $2, '{}', '{}', '{}', $3, md5(random()::text))`, pid, fmt.Sprintf("Port %d is now open", 8000+i), baseline); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.pool.Exec(ctx, `INSERT INTO events (id, project_id, type, severity, summary, previous, current, source, baseline, dedup_key)
		VALUES (gen_random_uuid(), $1, 'PORT_CLOSED', 'low', 'Port 21 is no longer open', '{}', '{}', '{}', false, md5(random()::text))`, pid); err != nil {
		t.Fatal(err)
	}
	var ports struct {
		Days []struct {
			Day      string `json:"day"`
			Total    int    `json:"total"`
			Projects []struct {
				Name  string `json:"name"`
				Total int    `json:"total"`
			} `json:"projects"`
		} `json:"port_growth"`
	}
	if err := json.Unmarshal(admin.want(200, "GET", "/api/v1/dashboard", nil).body, &ports); err != nil {
		t.Fatal(err)
	}
	if len(ports.Days) != 1 || ports.Days[0].Total != 2 || len(ports.Days[0].Projects) != 1 || ports.Days[0].Projects[0].Name != "Growth" || ports.Days[0].Day != time.Now().UTC().Format("2006-01-02") {
		t.Errorf("new ports per day = %+v; want 2 for Growth today", ports.Days)
	}
	if ps := out.Growth[0].Projects; len(ps) != 2 || ps[0].Name != "Growth" || ps[0].Total != 2 || ps[1].Name != "Second" || ps[1].Total != 1 {
		t.Errorf("projects of the day = %+v; want Growth 2, then Second 1", out.Growth[0].Projects)
	}
}

func TestAssetListShowsAddressHostsWithHostnames(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	ctx := context.Background()
	pid := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Hosts", "targets": []map[string]any{{"value": "hosts.example"}, {"value": "203.0.113.50"}}}).json(t)["id"].(string)
	add := func(typ, value, scope string, profile bool) {
		t.Helper()
		var id string
		if err := e.pool.QueryRow(ctx, `INSERT INTO assets (id, project_id, type, value, root_domain, scope_status, verification)
			VALUES (gen_random_uuid(), $1, $2, $3, '', $4, 'verified') RETURNING id::text`, pid, typ, value, scope).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if profile {
			if _, err := e.pool.Exec(ctx, `INSERT INTO host_profiles (asset_id, project_id, ips, ports, ports_checked_at) VALUES ($1::uuid, $2, ARRAY[$3], '{22}', now())`, id, pid, value); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("subdomain", "www.hosts.example", "in_scope", false)
	add("ip_address", "203.0.113.50", "in_scope", true)       // an address target: a host of its own
	add("ip_address", "198.51.100.9", "out_of_scope", false)  // merely what a hostname resolves to
	add("dns_record", "www.hosts.example A 198.51.100.9", "in_scope", false)
	values := func(path string) string {
		t.Helper()
		var out struct {
			Items []struct {
				Value   string `json:"value"`
				Profile *struct {
					Ports []int `json:"ports"`
				} `json:"profile"`
			} `json:"items"`
		}
		if err := json.Unmarshal(admin.want(200, "GET", path, nil).body, &out); err != nil {
			t.Fatal(err)
		}
		var v []string
		for _, i := range out.Items {
			s := i.Value
			if i.Profile != nil && len(i.Profile.Ports) > 0 {
				s += fmt.Sprintf(" ports=%v", i.Profile.Ports)
			}
			v = append(v, s)
		}
		sort.Strings(v)
		return strings.Join(v, "; ")
	}
	// What the Assets page asks for by default: hostnames and scanned addresses together, with the open ports.
	if got := values("/api/v1/assets?project_id=" + pid + "&type=host&scope=in_scope"); got != "203.0.113.50 ports=[22]; www.hosts.example" {
		t.Errorf("hosts = %q", got)
	}
	// An address that is only a DNS answer is not a host.
	if got := values("/api/v1/assets?project_id=" + pid + "&type=host"); strings.Contains(got, "198.51.100.9") || strings.Contains(got, " A ") {
		t.Errorf("type=host lists things that are not hosts: %q", got)
	}
	if got := values("/api/v1/assets?project_id=" + pid + "&type=subdomain"); got != "www.hosts.example" {
		t.Errorf("subdomains = %q", got)
	}
	admin.want(400, "GET", "/api/v1/assets?type=everything", nil)
}

// Lists can be read by page number: offset skips rows and the answer says how many there are in all.
func TestListsCanBeReadByPageNumber(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	ctx := context.Background()
	pid := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Pages", "targets": []map[string]any{{"value": "pages.example"}}}).json(t)["id"].(string)
	for i := 0; i < 7; i++ {
		var aid string
		if err := e.pool.QueryRow(ctx, `INSERT INTO assets (id, project_id, type, value, root_domain, scope_status, verification)
			VALUES (gen_random_uuid(), $1, 'subdomain', $2, 'pages.example', 'in_scope', 'verified') RETURNING id::text`, pid, fmt.Sprintf("h%d.pages.example", i)).Scan(&aid); err != nil {
			t.Fatal(err)
		}
		if _, err := e.pool.Exec(ctx, `INSERT INTO events (id, project_id, type, severity, asset_id, summary, dedup_key, baseline)
			VALUES (gen_random_uuid(), $1, 'ASSET_DISCOVERED', 'info', $2::uuid, $3, $4, false)`, pid, aid, fmt.Sprintf("found h%d", i), fmt.Sprintf("k%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	type page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
		Total int `json:"total"`
	}
	read := func(path string) page {
		t.Helper()
		var p page
		if err := json.Unmarshal(admin.want(200, "GET", path, nil).body, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, list := range []string{"/api/v1/assets?project_id=" + pid, "/api/v1/events?project_id=" + pid + "&type=ASSET_DISCOVERED", "/api/v1/alerts?project_id=" + pid + "&kind=new_subdomain"} {
		seen := map[string]bool{}
		for pageNo, want := range []int{3, 3, 1, 0} {
			p := read(fmt.Sprintf("%s&limit=3&offset=%d", list, pageNo*3))
			if p.Total != 7 || len(p.Items) != want {
				t.Fatalf("%s page %d: %d items, total %d; want %d of 7", list, pageNo+1, len(p.Items), p.Total, want)
			}
			for _, it := range p.Items {
				if seen[it.ID] {
					t.Errorf("%s: %s appears on two pages", list, it.ID)
				}
				seen[it.ID] = true
			}
		}
		if len(seen) != 7 {
			t.Errorf("%s: the pages held %d different rows, want 7", list, len(seen))
		}
		admin.want(400, "GET", list+"&offset=-1", nil)
		admin.want(400, "GET", list+"&offset=abc", nil)
		admin.want(400, "GET", list+"&offset=99999999", nil)
	}
	// Scans and the audit log report a total too.
	if p := read("/api/v1/scans?project_id=" + pid + "&offset=0"); p.Total != 0 || len(p.Items) != 0 {
		t.Errorf("scans of a project never scanned: %+v", p)
	}
	all := read("/api/v1/audit-logs?limit=200")
	if all.Total < 2 || all.Total != len(all.Items) {
		t.Fatalf("audit log: %d items, total %d", len(all.Items), all.Total)
	}
	if p := read("/api/v1/audit-logs?limit=1&offset=1"); len(p.Items) != 1 || p.Items[0].ID != all.Items[1].ID || p.Total != all.Total {
		t.Errorf("audit log, second entry by offset: %+v", p)
	}
	admin.want(400, "GET", "/api/v1/audit-logs?offset=x", nil)
}

// A session started over HTTPS gets a Secure cookie even when no public URL is configured: the
// frontend proxy says the connection was HTTPS, and only a trusted proxy is believed.
func TestSessionCookieIsSecureOverHTTPS(t *testing.T) {
	login := func(e *env, proto string) string {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"email": "admin@example.com", "password": adminPassword})
		req, _ := http.NewRequest("POST", e.url+"/api/v1/auth/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if proto != "" {
			req.Header.Set("X-Forwarded-Proto", proto)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("login: status %d", res.StatusCode)
		}
		return res.Header.Get("Set-Cookie")
	}
	trusting := newEnv(t, func(c *config.Config) { c.Server.TrustedProxies = "127.0.0.0/8,::1/128" })
	trusting.setupAdmin()
	if sc := login(trusting, "https"); !strings.Contains(sc, "Secure") {
		t.Errorf("over HTTPS through the proxy the cookie must be Secure: %s", sc)
	}
	if sc := login(trusting, "http"); strings.Contains(sc, "Secure") {
		t.Errorf("over plain HTTP the cookie must stay usable: %s", sc)
	}
	if sc := login(trusting, ""); strings.Contains(sc, "Secure") {
		t.Errorf("without the header the cookie is not Secure: %s", sc)
	}
	// A client that is not the proxy cannot switch the flag by sending the header itself.
	plain := newEnv(t, nil)
	plain.setupAdmin()
	if sc := login(plain, "https"); strings.Contains(sc, "Secure") {
		t.Errorf("the header was believed from an untrusted client: %s", sc)
	}
}
