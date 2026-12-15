package worker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/watchtower-easm/watchtower/internal/ai"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// waitAICheck waits until the provider's check leaves PENDING/RUNNING.
func (e *env) waitAICheck(provider string) db.AiProvider {
	e.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		row, err := e.q.GetAIProvider(context.Background(), provider)
		if err != nil {
			e.t.Fatal(err)
		}
		if row.CheckState == "OK" || row.CheckState == "FAILED" {
			return row
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("check of %s still %s", provider, row.CheckState)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (e *env) storeAI(provider, baseURL, key string) {
	e.t.Helper()
	ctx := context.Background()
	// Start from nothing, so a key stored by an earlier step is gone when key is empty.
	if _, err := e.q.ResetAIProvider(ctx, db.ResetAIProviderParams{Provider: provider}); err != nil {
		e.t.Fatal(err)
	}
	if err := e.q.UpdateAIProvider(ctx, db.UpdateAIProviderParams{Enabled: false, BaseUrl: baseURL, Model: "", ResetCheck: true, Provider: provider}); err != nil {
		e.t.Fatal(err)
	}
	if key != "" {
		sealed, err := e.box.Seal([]byte(key), "ai:"+provider)
		if err != nil {
			e.t.Fatal(err)
		}
		if err := e.q.SetAIProviderSecret(ctx, db.SetAIProviderSecretParams{Secret: sealed, Hint: "••••", Provider: provider}); err != nil {
			e.t.Fatal(err)
		}
	}
}

func TestWorkerRunsAIConnectionChecks(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var auth atomic.Value
	auth.Store("")
	var gate atomic.Pointer[chan struct{}] // lets the test keep one answer back
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		if g := gate.Load(); g != nil {
			<-*g
		}
		if r.URL.Path != "/api/tags" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"models":[{"name":"qwen2.5:14b"},{"name":"llama3.1:8b"}]}`))
	}))
	defer ollama.Close()

	_, stop := e.start()

	// The real client refuses loopback: a provider address must never reach Watchtower's own host.
	e.storeAI("ollama", ollama.URL, "")
	if _, err := e.q.RequestAICheck(ctx, "ollama"); err != nil {
		t.Fatal(err)
	}
	row := e.waitAICheck("ollama")
	if row.CheckState != "FAILED" || !strings.Contains(row.CheckDetail, "refused to connect: loopback address") {
		t.Fatalf("loopback must be refused: %s %q", row.CheckState, row.CheckDetail)
	}
	if string(row.Models) != "[]" || row.CheckedAt == nil || row.CheckLeaseUntil != nil {
		t.Fatalf("failed check left state behind: models %s", row.Models)
	}

	// From here the fake provider on loopback stands in for one on the network.
	stop()
	e.aiClient = func(ai.Descriptor, time.Duration) *http.Client { return &http.Client{Timeout: 10 * time.Second} }
	e.start()

	if _, err := e.q.RequestAICheck(ctx, "ollama"); err != nil {
		t.Fatal(err)
	}
	row = e.waitAICheck("ollama")
	var models []string
	_ = json.Unmarshal(row.Models, &models)
	if row.CheckState != "OK" || strings.Join(models, ",") != "llama3.1:8b,qwen2.5:14b" || !strings.Contains(row.CheckDetail, "2 models") {
		t.Fatalf("check: %s %q %v", row.CheckState, row.CheckDetail, models)
	}
	if auth.Load() != "" {
		t.Fatalf("no key is stored, but a credential was sent: %q", auth.Load())
	}

	// A stored token is decrypted by the worker and sent as a bearer token.
	e.storeAI("ollama", ollama.URL, "proxy-token-12345678")
	if _, err := e.q.RequestAICheck(ctx, "ollama"); err != nil {
		t.Fatal(err)
	}
	if row = e.waitAICheck("ollama"); row.CheckState != "OK" || auth.Load() != "Bearer proxy-token-12345678" {
		t.Fatalf("token: %s %q", row.CheckState, auth.Load())
	}

	// A key the worker cannot decrypt (sealed for another provider) fails with a clear message and
	// is not sent anywhere.
	auth.Store("untouched")
	sealed, _ := e.box.Seal([]byte("some-other-key-123"), "ai:venice")
	if err := e.q.SetAIProviderSecret(ctx, db.SetAIProviderSecretParams{Secret: sealed, Hint: "••••", Provider: "ollama"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.q.RequestAICheck(ctx, "ollama"); err != nil {
		t.Fatal(err)
	}
	if row = e.waitAICheck("ollama"); row.CheckState != "FAILED" || !strings.Contains(row.CheckDetail, "could not be decrypted") || auth.Load() != "untouched" {
		t.Fatalf("undecryptable key: %s %q, request sent: %v", row.CheckState, row.CheckDetail, auth.Load() != "untouched")
	}

	// A hosted provider with no key fails without a request.
	if _, err := e.q.RequestAICheck(ctx, "claude"); err != nil {
		t.Fatal(err)
	}
	if row = e.waitAICheck("claude"); row.CheckState != "FAILED" || row.CheckDetail != "No API key is stored." {
		t.Fatalf("claude without key: %s %q", row.CheckState, row.CheckDetail)
	}

	// A result that arrives after the configuration changed is dropped: it describes the old address.
	e.storeAI("ollama", ollama.URL, "")
	held := make(chan struct{})
	gate.Store(&held)
	if _, err := e.q.RequestAICheck(ctx, "ollama"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		r, _ := e.q.GetAIProvider(ctx, "ollama")
		if r.CheckState == "RUNNING" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("check was never claimed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.storeAI("ollama", "http://192.0.2.99:11434", "") // the administrator saves a new address meanwhile
	gate.Store(nil)
	close(held)
	time.Sleep(600 * time.Millisecond)
	row, _ = e.q.GetAIProvider(ctx, "ollama")
	if row.CheckState != "NONE" || string(row.Models) != "[]" || row.CheckDetail != "" {
		t.Fatalf("a stale result was stored: %s %q %s", row.CheckState, row.CheckDetail, row.Models)
	}
	if strings.Contains(e.logs.String(), "proxy-token-12345678") || strings.Contains(e.logs.String(), "some-other-key-123") {
		t.Fatal("a key reached the worker log")
	}
}

// A check whose worker died is run again by the next worker once its lease has passed.
func TestAICheckIsTakenOverAfterItsLease(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.q.RequestAICheck(ctx, "claude"); err != nil {
		t.Fatal(err)
	}
	first, err := e.q.ClaimAICheck(ctx)
	if err != nil || first.Provider != "claude" || first.CheckState != "RUNNING" {
		t.Fatalf("claim: %+v %v", first.CheckState, err)
	}
	if _, err := e.q.ClaimAICheck(ctx); err == nil {
		t.Fatal("a running check was claimed twice")
	}
	if _, err := e.pool.Exec(ctx, `UPDATE ai_providers SET check_lease_until = now() - interval '1 second' WHERE provider = 'claude'`); err != nil {
		t.Fatal(err)
	}
	e.start()
	if row := e.waitAICheck("claude"); row.CheckState != "FAILED" || row.CheckDetail != "No API key is stored." {
		t.Fatalf("takeover: %s %q", row.CheckState, row.CheckDetail)
	}
}
