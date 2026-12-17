package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const goodKey = "sk-test-0123456789"

func provider(t *testing.T, id string) Descriptor {
	t.Helper()
	d, ok := Lookup(id)
	if !ok {
		t.Fatalf("provider %s missing", id)
	}
	return d
}

func bearerOK(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer "+goodKey }

func check(t *testing.T, id, base, key string) (Result, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return Check(ctx, &http.Client{Timeout: 10 * time.Second}, provider(t, id), base, key)
}

func wantErr(t *testing.T, err error, contains string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("want *ai.Error containing %q, got %v", contains, err)
	}
	if !strings.Contains(e.Msg, contains) {
		t.Fatalf("error %q does not contain %q", e.Msg, contains)
	}
}

func TestProvidersAreTheSupportedSet(t *testing.T) {
	var ids []string
	for _, p := range Providers() {
		ids = append(ids, p.ID)
	}
	if strings.Join(ids, ",") != "claude,openrouter,ollama,venice,deepseek" {
		t.Fatalf("providers: %v", ids)
	}
	for _, p := range Providers() {
		if p.BaseURLEditable != p.Local || (p.DefaultBaseURL == "") == !p.BaseURLEditable {
			t.Fatalf("%s: inconsistent address settings", p.ID)
		}
		if !p.BaseURLEditable && !strings.HasPrefix(p.DefaultBaseURL, "https://") {
			t.Fatalf("%s: hosted provider must use https", p.ID)
		}
	}
}

func TestClaudeCheckReadsEveryPage(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Api-Key") != goodKey || r.Header.Get("Anthropic-Version") != "2023-06-01" || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("limit") != "1000" {
			t.Errorf("limit: %q", r.URL.RawQuery)
		}
		switch r.URL.Query().Get("after_id") {
		case "":
			_, _ = w.Write([]byte(`{"data":[{"id":"claude-opus-5-5","type":"model"},{"id":"claude-sonnet-5-5","type":"model"}],"has_more":true,"first_id":"claude-opus-5-5","last_id":"claude-sonnet-5-5"}`))
		case "claude-sonnet-5-5":
			_, _ = w.Write([]byte(`{"data":[{"id":"claude-haiku-5-5","type":"model"}],"has_more":false,"first_id":"claude-haiku-5-5","last_id":"claude-haiku-5-5"}`))
		default:
			t.Errorf("unexpected after_id %q", r.URL.Query().Get("after_id"))
		}
	}))
	defer srv.Close()

	res, err := check(t, "claude", srv.URL, goodKey)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Models, ",") != "claude-haiku-5-5,claude-opus-5-5,claude-sonnet-5-5" || !strings.Contains(res.Detail, "3 models") {
		t.Fatalf("result: %+v", res)
	}
	calls = 0
	_, err = check(t, "claude", srv.URL, "sk-wrong-key-000")
	wantErr(t, err, "rejected the API key (HTTP 401)")
	if calls != 1 {
		t.Fatalf("a rejected key must not be retried, got %d requests", calls)
	}
}

func TestOpenRouterCheckValidatesTheKeyThenListsModels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/key":
			if !bearerOK(r) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":401,"message":"Missing Authentication header"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"label":"sk-or-v1-abc","limit":null,"usage":0,"is_free_tier":false}}`))
		case "/api/v1/models":
			_, _ = w.Write([]byte(`{"data":[{"id":"openai/gpt-5","name":"GPT-5"},{"id":"anthropic/claude-sonnet-5.5"},{"id":"anthropic/claude-sonnet-5.5"},{"id":"bad id with spaces"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := check(t, "openrouter", srv.URL+"/api/v1", goodKey)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Models, ",") != "anthropic/claude-sonnet-5.5,openai/gpt-5" {
		t.Fatalf("duplicates and invalid names must be dropped, got %v", res.Models)
	}
	_, err = check(t, "openrouter", srv.URL+"/api/v1", "sk-wrong-key-000")
	wantErr(t, err, "HTTP 401")
	_, err = check(t, "openrouter", srv.URL+"/api/v1", "")
	wantErr(t, err, "No API key is stored")
}

func TestVeniceCheckReadsTheKeyStatusAndTextModels(t *testing.T) {
	permitted := true
	var modelQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/api_keys/rate_limits":
			if !bearerOK(r) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"Authentication failed"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"accessPermitted": permitted, "apiTier": map[string]any{"id": "paid", "isCharged": true}}})
		case "/api/v1/models":
			modelQuery = r.URL.RawQuery
			_, _ = w.Write([]byte(`{"object":"list","type":"text","data":[{"id":"venice-uncensored","type":"text"},{"id":"qwen3-235b","type":"text"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := check(t, "venice", srv.URL+"/api/v1", goodKey)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Models, ",") != "qwen3-235b,venice-uncensored" || modelQuery != "type=text" {
		t.Fatalf("models %v, query %q", res.Models, modelQuery)
	}
	permitted = false
	_, err = check(t, "venice", srv.URL+"/api/v1", goodKey)
	wantErr(t, err, "no API access")
	_, err = check(t, "venice", srv.URL+"/api/v1", "sk-wrong-key-000")
	wantErr(t, err, "HTTP 401")
}

func TestOllamaCheckListsInstalledModels(t *testing.T) {
	var body = `{"models":[{"name":"llama3.1:8b","model":"llama3.1:8b","size":4920753328},{"name":"qwen2.5:14b","model":"qwen2.5:14b"}]}`
	var sawAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/api/tags" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	res, err := check(t, "ollama", srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Models, ",") != "llama3.1:8b,qwen2.5:14b" || sawAuth != "" {
		t.Fatalf("models %v, auth %q", res.Models, sawAuth)
	}
	if _, err := check(t, "ollama", srv.URL, goodKey); err != nil || sawAuth != "Bearer "+goodKey {
		t.Fatalf("an optional token must be sent as a bearer token: %v %q", err, sawAuth)
	}
	body = `{"models":[]}`
	res, err = check(t, "ollama", srv.URL, "")
	if err != nil || !strings.Contains(res.Detail, "No model is installed") {
		t.Fatalf("empty Ollama: %+v %v", res, err)
	}
	_, err = check(t, "ollama", srv.URL+"/elsewhere", "")
	wantErr(t, err, "HTTP 404")
	body = `<html>a router login page</html>`
	_, err = check(t, "ollama", srv.URL, "")
	wantErr(t, err, "not the JSON")
	body = `{"status":"ok"}`
	_, err = check(t, "ollama", srv.URL, "")
	wantErr(t, err, "did not contain a model list")
}

// What another service answers must never reach the administrator through an error message: the
// address is typed by a user and could point at an internal service.
func TestErrorsNeverRepeatTheResponseBody(t *testing.T) {
	for _, code := range []int{200, 400, 403, 500} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`INTERNAL-SECRET-VALUE`))
		}))
		_, err := check(t, "ollama", srv.URL, "")
		srv.Close()
		if err == nil || strings.Contains(err.Error(), "INTERNAL-SECRET-VALUE") {
			t.Fatalf("status %d: %v", code, err)
		}
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"models":[{"name":"x"}]}`))
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/api/tags", http.StatusFound)
	}))
	defer srv.Close()
	ctx := context.Background()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	_, err := Check(ctx, client, provider(t, "ollama"), srv.URL, "")
	wantErr(t, err, "redirects elsewhere")
}

func TestNetworkPolicyOfTheProviderClients(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"models":[]}`))
	}))
	defer srv.Close()
	ctx := context.Background()

	// Loopback: refused even for a local provider (inside a container it is Watchtower itself).
	ollama := provider(t, "ollama")
	_, err := Check(ctx, Client(ollama, 5*time.Second), ollama, srv.URL, "")
	wantErr(t, err, "refused to connect: loopback address")
	// Cloud metadata (link-local): refused.
	_, err = Check(ctx, Client(ollama, 2*time.Second), ollama, "http://169.254.169.254", "")
	wantErr(t, err, "link-local")
	// A hosted provider never uses plain http, even if an address were stored for it.
	claude := provider(t, "claude")
	_, err = Check(ctx, Client(claude, 2*time.Second), claude, "http://192.0.2.10", goodKey)
	wantErr(t, err, "only https")
	// A hosted provider is never reached on a private address.
	or := provider(t, "openrouter")
	_, err = Check(ctx, Client(or, 2*time.Second), or, "https://10.1.2.3", goodKey)
	wantErr(t, err, "private address")
	// A local provider may be on a private network or a public address; a hosted one only public.
	// (203.0.113.7 stood for "a public address" here until 17 December 2026; it is a documentation
	// address, refused since then like the other reserved ranges.)
	for _, a := range []string{"10.1.2.3", "172.17.0.1", "192.168.1.20", "fd00::5", "8.8.8.8"} {
		if err := policyFor(ollama).Permitted(netip.MustParseAddr(a)); err != nil {
			t.Errorf("ollama to %s refused: %v", a, err)
		}
	}
	for _, a := range []string{"127.0.0.1", "::1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "203.0.113.7"} {
		if policyFor(ollama).Permitted(netip.MustParseAddr(a)) == nil {
			t.Errorf("ollama to %s allowed", a)
		}
	}
	for _, a := range []string{"10.1.2.3", "172.17.0.1", "192.168.1.20", "127.0.0.1", "169.254.169.254"} {
		if policyFor(claude).Permitted(netip.MustParseAddr(a)) == nil {
			t.Errorf("claude to %s allowed", a)
		}
	}
}

func TestValidateBaseURL(t *testing.T) {
	good := map[string]string{
		"http://192.168.1.20:11434":       "http://192.168.1.20:11434",
		" https://ollama.example.org/ ":   "https://ollama.example.org",
		"http://10.0.0.5:11434/ollama/":   "http://10.0.0.5:11434/ollama",
		"http://[fd00::5]:11434":          "http://[fd00::5]:11434",
	}
	for in, want := range good {
		got, err := ValidateBaseURL(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "192.168.1.20:11434", "ftp://x", "http://", "http://u:p@host", "http://h/?x=1", "http://h/#f", "javascript:alert(1)", "http://" + strings.Repeat("a", 300)} {
		if _, err := ValidateBaseURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestValidModel(t *testing.T) {
	for _, m := range []string{"claude-opus-5-5", "anthropic/claude-sonnet-5.5", "llama3.1:8b", "qwen2.5-coder:32b-instruct-q4_K_M", "model@v2", "anthropic/claude-fable-5.2[1m]", "openai/gpt-5:free"} {
		if !ValidModel(m) {
			t.Errorf("%q refused", m)
		}
	}
	for _, m := range []string{"", " x", "a b", "-x", "x;rm", strings.Repeat("a", 201)} {
		if ValidModel(m) {
			t.Errorf("%q accepted", m)
		}
	}
}

func TestDeepSeekCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/models" {
			http.NotFound(w, r)
			return
		}
		if !bearerOK(r) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"Authentication Fails"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"deepseek-reasoner","object":"model"},{"id":"deepseek-chat","object":"model"}]}`))
	}))
	defer srv.Close()

	res, err := check(t, "deepseek", srv.URL, goodKey)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Models, ",") != "deepseek-chat,deepseek-reasoner" {
		t.Fatalf("models %v", res.Models)
	}
	_, err = check(t, "deepseek", srv.URL, "sk-wrong-key-000")
	wantErr(t, err, "HTTP 401")
	if d, _ := Lookup("deepseek"); d.DefaultBaseURL != "https://api.deepseek.com" || !d.NeedsKey {
		t.Fatalf("descriptor: %+v", d)
	}
}
