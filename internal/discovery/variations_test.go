package discovery_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/watchtower-easm/watchtower/internal/ai"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/testdb"
)

func (h *harness) file(name string) string {
	b, _ := os.ReadFile(filepath.Join(h.bin, name))
	return string(b)
}

// sources returns "tool/provider" for every source recorded for a host.
func (h *harness) sources(projectID uuid.UUID, host string) string {
	h.t.Helper()
	rows, err := h.pool.Query(context.Background(), `SELECT s.tool_id || '/' || s.provider FROM asset_sources s JOIN assets a ON a.id = s.asset_id
		WHERE a.project_id = $1 AND a.value = $2 AND a.type IN ('subdomain', 'root_domain') ORDER BY 1`, projectID, host)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

const twoKnown = `{"host":"www.shop.test","input":"shop.test","sources":["crtsh"]}` + "\n" + `{"host":"api.shop.test","input":"shop.test","sources":["crtsh"]}` + "\n"

func TestAlterxVariationsAreKeptOnlyWhenTheyExist(t *testing.T) {
	h := newHarness(t)
	p := h.project("Perm", 1, 3, []string{"shop.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", twoKnown)
	// What alterx prints: real variations, a known name, a name of another domain, an upper-case
	// name, something that is no host name, and a name far too deep.
	testdb.Put(t, h.bin, "alterx.txt", "api-v2.shop.test\ndev-api.shop.test\nwww.shop.test\nlogin.other.test\nAPI-STG.shop.test\nnot a host!!\na.b.c.d.e.shop.test\napi-v2.shop.test\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "203.0.113.1")+rec("www.shop.test", "a", "203.0.113.2")+rec("api.shop.test", "a", "203.0.113.3")+
		rec("api-v2.shop.test", "a", "203.0.113.4")+rec("api-stg.shop.test", "a", "203.0.113.5")+rec("login.other.test", "a", "203.0.113.66"))

	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s", s.State, s.Stats)
	}
	// alterx was given the known names of the domain, and the settings.
	if got := strings.Fields(h.file("alterx.input")); strings.Join(got, ",") != "api.shop.test,shop.test,www.shop.test" {
		t.Errorf("names given to alterx: %v", got)
	}
	if argv := h.file("alterx.argv"); !strings.Contains(argv, "-silent -duc -limit 5000 -en") {
		t.Errorf("alterx arguments: %q", argv)
	}
	// Only proper names under the domain that are not known yet are asked about, each once.
	asked := map[string]int{}
	for _, q := range strings.Fields(h.file("dnsx.queried")) {
		asked[q]++
	}
	for _, name := range []string{"login.other.test", "a.b.c.d.e.shop.test"} {
		if asked[name] != 0 {
			t.Errorf("%s was queried: a tool's output must not widen the scan", name)
		}
	}
	if asked["dev-api.shop.test"] != 1 {
		t.Errorf("dev-api.shop.test queried %d times, want once (the existence check only)", asked["dev-api.shop.test"])
	}
	// The two that exist are assets, found by alterx, verified, and announced like any new subdomain.
	hosts := h.assets(p.ID, "subdomain")
	for _, name := range []string{"api-v2.shop.test", "api-stg.shop.test"} {
		if a, ok := hosts[name]; !ok || a.Verification != "verified" || a.Status != "active" {
			t.Errorf("%s: %+v", name, a)
		}
		if src := h.sources(p.ID, name); !strings.Contains(src, "alterx/") {
			t.Errorf("%s sources: %s", name, src)
		}
	}
	for _, name := range []string{"dev-api.shop.test", "login.other.test", "a.b.c.d.e.shop.test"} {
		if _, ok := hosts[name]; ok {
			t.Errorf("%s was stored", name)
		}
	}
	e := h.execs(s.ID)["alterx:shop.test"]
	if e.State != "COMPLETED" || e.Findings != 2 || !strings.Contains(e.Detail, "3 variations built from 3 known names and checked in DNS: 2 new names exist.") || e.ToolVersion != "0.1.0" {
		t.Errorf("alterx step: %s findings=%d version=%q %q", e.State, e.Findings, e.ToolVersion, e.Detail)
	}
	// No AI provider is connected: the AI step is not part of the scan at all.
	if _, planned := h.execs(s.ID)["ai-subdomains:shop.test"]; planned {
		t.Error("the AI step was planned although no AI provider is connected")
	}

	// A second scan finds nothing new and announces nothing again.
	s2 := h.scan(p.ID)
	if e := h.execs(s2.ID)["alterx:shop.test"]; e.State != "COMPLETED" || e.Findings != 0 || !strings.Contains(e.Detail, "1 variations built from 5 known names") {
		t.Errorf("second run: %s findings=%d %q", e.State, e.Findings, e.Detail)
	}
	for _, ev := range h.events(p.ID, &s2.ID, true) {
		if strings.HasPrefix(ev, "ASSET_DISCOVERED") {
			t.Errorf("announced again: %s", ev)
		}
	}
	// The first scan was the project's starting point; the events exist all the same.
	all := strings.Join(h.events(p.ID, &s.ID, false), "\n")
	if !strings.Contains(all, "ASSET_DISCOVERED api-v2.shop.test") || !strings.Contains(all, "ASSET_DISCOVERED api-stg.shop.test") {
		t.Errorf("events of scan 1:\n%s", all)
	}

	// A broken alterx is a failed step like any other tool's, and the rest of the scan still runs.
	testdb.Put(t, h.bin, "alterx.fail", "1")
	s3 := h.scan(p.ID)
	if e := h.execs(s3.ID)["alterx:shop.test"]; e.State != "FAILED" || s3.State != "PARTIALLY_COMPLETED" || h.execs(s3.ID)["dnsx:resolve hostnames"].State != "COMPLETED" {
		t.Errorf("failing alterx: step %s, scan %s", e.State, s3.State)
	}
}

func TestAlterxInAWildcardZoneAndSwitchedOff(t *testing.T) {
	h := newHarness(t)
	// A zone that answers for any name: a variation that resolves to the wildcard address proves nothing.
	p := h.project("Wild", 1, 3, []string{"shop.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", twoKnown)
	testdb.Put(t, h.bin, "wildcard.jsonl", `{"host":"HOST","a":["192.0.2.200"],"status_code":"NOERROR"}`+"\n")
	testdb.Put(t, h.bin, "alterx.txt", "api-v2.shop.test\nreal.shop.test\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "203.0.113.1")+rec("www.shop.test", "a", "203.0.113.2")+rec("api.shop.test", "a", "203.0.113.3")+
		rec("api-v2.shop.test", "a", "192.0.2.200")+rec("real.shop.test", "a", "203.0.113.9"))
	s := h.scan(p.ID)
	hosts := h.assets(p.ID, "subdomain")
	if _, ok := hosts["api-v2.shop.test"]; ok {
		t.Error("a name that only matches the wildcard answer was stored")
	}
	if _, ok := hosts["real.shop.test"]; !ok {
		t.Error("a name with its own address in a wildcard zone was dropped")
	}
	if e := h.execs(s.ID)["alterx:shop.test"]; e.Findings != 1 || !strings.Contains(e.Detail, "1 more resolved but only match the domain's wildcard answer") {
		t.Errorf("alterx step: findings=%d %q", e.Findings, e.Detail)
	}

	// Switched off for a project: not planned, not run.
	_ = os.Remove(filepath.Join(h.bin, "alterx.argv"))
	off := h.project("Off", 1, 3, []string{"quiet.test"}, nil, map[string]bool{"alterx": false})
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"www.quiet.test","input":"quiet.test","sources":["crtsh"]}`+"\n")
	s2 := h.scan(off.ID)
	if _, planned := h.execs(s2.ID)["alterx:quiet.test"]; planned || h.file("alterx.argv") != "" {
		t.Error("alterx ran in a project that switched it off")
	}
	// A passive-only project sends no DNS queries, so neither step is planned there.
	passive := h.project("Passive", 0, 3, []string{"calm.test"}, nil, nil)
	s3 := h.scan(passive.ID)
	if _, planned := h.execs(s3.ID)["alterx:calm.test"]; planned || h.file("alterx.argv") != "" {
		t.Error("alterx was planned in a passive-only project")
	}
}

func TestAlterxWildcardRotatingAddressIsCaughtByTheBatch(t *testing.T) {
	h := newHarness(t)
	// A wildcard zone that rotates between address sets. The start-of-scan sample only saw 198.51.100.1;
	// a second wildcard address (203.0.113.50) was never sampled, so on its own each guessed name that
	// lands on it looks real. A flood of guesses all landing on it exposes it as a wildcard answer.
	p := h.project("Rot", 1, 3, []string{"shop.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", twoKnown)
	testdb.Put(t, h.bin, "wildcard.jsonl", `{"host":"HOST","a":["198.51.100.1"],"status_code":"NOERROR"}`+"\n")
	testdb.Put(t, h.bin, "alterx.txt", "w1.shop.test\nw2.shop.test\nw3.shop.test\nw4.shop.test\nw5.shop.test\nreal.shop.test\n")
	flood := rec("w1.shop.test", "a", "203.0.113.50") + rec("w2.shop.test", "a", "203.0.113.50") + rec("w3.shop.test", "a", "203.0.113.50") +
		rec("w4.shop.test", "a", "203.0.113.50") + rec("w5.shop.test", "a", "203.0.113.50")
	testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "203.0.113.1")+rec("www.shop.test", "a", "203.0.113.2")+rec("api.shop.test", "a", "203.0.113.3")+
		flood+rec("real.shop.test", "a", "203.0.113.99"))

	s := h.scan(p.ID)
	hosts := h.assets(p.ID, "subdomain")
	// The five names sharing the un-sampled wildcard address are discarded, not stored as new hosts.
	for _, name := range []string{"w1.shop.test", "w2.shop.test", "w3.shop.test", "w4.shop.test", "w5.shop.test"} {
		if _, ok := hosts[name]; ok {
			t.Errorf("%s: a rotating wildcard answer was stored as a new subdomain", name)
		}
	}
	// The one name with its own distinct address is still kept.
	if _, ok := hosts["real.shop.test"]; !ok {
		t.Error("real.shop.test: a name with its own address in a wildcard zone was dropped")
	}
	if e := h.execs(s.ID)["alterx:shop.test"]; e.Findings != 1 || !strings.Contains(e.Detail, "5 more resolved but only match the domain's wildcard answer") {
		t.Errorf("alterx step: findings=%d %q", e.Findings, e.Detail)
	}
}

func TestAlterxNestedWildcardZoneIsCaughtByTheBatch(t *testing.T) {
	h := newHarness(t)
	// The scope root shop.test is not a wildcard, so the start-of-scan sample (which probes only the
	// roots) finds nothing. But a zone discovered during the scan, stg.shop.test, answers 198.51.100.7
	// for any name. A flood of variations under it all land there and must be discarded, including one
	// two labels deep whose own immediate parent (dash.stg.shop.test) holds only itself: the confirmed
	// ancestor stg.shop.test still catches it. A name with its own address in that zone is kept.
	p := h.project("Nest", 1, 3, []string{"shop.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"a.stg.shop.test","input":"shop.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "alterx.txt", "0-a.stg.shop.test\n0-b.stg.shop.test\n0-c.stg.shop.test\n0-d.stg.shop.test\n0-e.dash.stg.shop.test\nreal.stg.shop.test\n")
	wild := rec("0-a.stg.shop.test", "a", "198.51.100.7") + rec("0-b.stg.shop.test", "a", "198.51.100.7") + rec("0-c.stg.shop.test", "a", "198.51.100.7") +
		rec("0-d.stg.shop.test", "a", "198.51.100.7") + rec("0-e.dash.stg.shop.test", "a", "198.51.100.7")
	testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "203.0.113.1")+rec("a.stg.shop.test", "a", "203.0.113.2")+
		wild+rec("real.stg.shop.test", "a", "203.0.113.9"))

	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s", s.State, s.Stats)
	}
	hosts := h.assets(p.ID, "subdomain")
	for _, name := range []string{"0-a.stg.shop.test", "0-b.stg.shop.test", "0-c.stg.shop.test", "0-d.stg.shop.test", "0-e.dash.stg.shop.test"} {
		if _, ok := hosts[name]; ok {
			t.Errorf("%s: a nested-zone wildcard answer was stored as a new subdomain", name)
		}
	}
	if _, ok := hosts["real.stg.shop.test"]; !ok {
		t.Error("real.stg.shop.test: a name with its own address in a nested wildcard zone was dropped")
	}
	if e := h.execs(s.ID)["alterx:shop.test"]; e.Findings != 1 || !strings.Contains(e.Detail, "5 more resolved but only match the domain's wildcard answer") {
		t.Errorf("alterx step: findings=%d %q", e.Findings, e.Detail)
	}
}

// fakeAI stands in for an AI provider that speaks Ollama's chat API.
type fakeAI struct {
	mu     sync.Mutex
	bodies []map[string]any
	auth   []string
	status int
	answer string
}

func (f *fakeAI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var b map[string]any
	_ = json.Unmarshal(raw, &b)
	f.mu.Lock()
	f.bodies = append(f.bodies, b)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	status, answer := f.status, f.answer
	f.mu.Unlock()
	if status != 0 && status != 200 {
		w.WriteHeader(status)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]any{"role": "assistant", "content": answer}, "done_reason": "stop"})
}

func (f *fakeAI) requests() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.bodies) }

func (f *fakeAI) last(t *testing.T) (system, user string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.bodies) == 0 {
		t.Fatal("the AI provider received no request")
	}
	for _, m := range f.bodies[len(f.bodies)-1]["messages"].([]any) {
		mm := m.(map[string]any)
		if mm["role"] == "system" {
			system = mm["content"].(string)
		} else {
			user = mm["content"].(string)
		}
	}
	return system, user
}

func (h *harness) connectAI(url, key string, enabled bool) {
	h.t.Helper()
	ctx := context.Background()
	if err := h.q.UpdateAIProvider(ctx, db.UpdateAIProviderParams{Enabled: enabled, BaseUrl: url, Model: "llama3.1:8b", Provider: "ollama"}); err != nil {
		h.t.Fatal(err)
	}
	if key != "" {
		sealed, err := h.box.Seal([]byte(key), "ai:ollama")
		if err != nil {
			h.t.Fatal(err)
		}
		if err := h.q.SetAIProviderSecret(ctx, db.SetAIProviderSecretParams{Secret: sealed, Hint: "••••", Provider: "ollama"}); err != nil {
			h.t.Fatal(err)
		}
	}
}

func TestAISubdomainGuessesAreOptionalAndChecked(t *testing.T) {
	h := newHarness(t)
	model := &fakeAI{answer: "Here are some likely names:\n1. pay-v3.shop.test\n- stg-wallet.shop.test\napi.shop.test\nlogin.other.test\n2fa.shop.test\n`PAY-V3.shop.test`\nshop.test\nhttp://x.shop.test/path\n"}
	srv := httptest.NewServer(model)
	defer srv.Close()
	h.runner.AIClient = func(ai.Descriptor, time.Duration) *http.Client { return &http.Client{Timeout: 10 * time.Second} }

	p := h.project("Guess", 1, 3, []string{"shop.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", twoKnown)
	testdb.Put(t, h.bin, "alterx.txt", "api-v2.shop.test\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "203.0.113.1")+rec("www.shop.test", "a", "203.0.113.2")+rec("api.shop.test", "a", "203.0.113.3")+
		rec("api-v2.shop.test", "a", "203.0.113.4")+rec("pay-v3.shop.test", "a", "203.0.113.5")+rec("2fa.shop.test", "a", "203.0.113.6")+rec("login.other.test", "a", "203.0.113.66"))

	// ---- no AI provider: the scan is exactly as it would be without the feature ----
	s := h.scan(p.ID)
	if _, planned := h.execs(s.ID)["ai-subdomains:shop.test"]; planned || s.State != "COMPLETED" || model.requests() != 0 {
		t.Fatalf("without a provider: planned=%v scan=%s requests=%d", planned, s.State, model.requests())
	}
	if strings.Contains(string(s.Stats), "ai-subdomains") || len(h.events(p.ID, &s.ID, false)) == 0 {
		t.Errorf("without a provider the scan must not mention the AI step: %s", s.Stats)
	}

	// ---- with a provider: the model sees the known names, including what alterx just found ----
	h.connectAI(srv.URL, "proxy-token-12345678", true)
	s2 := h.scan(p.ID)
	if s2.State != "COMPLETED" {
		t.Fatalf("scan with AI: %s %s", s2.State, s2.Stats)
	}
	system, user := model.last(t)
	for _, want := range []string{"Domain: shop.test", "Propose up to 300 further subdomains of shop.test", "<known_subdomains>", "api-v2.shop.test", "api.shop.test", "www.shop.test", "shop.test\n"} {
		if !strings.Contains(user, want) {
			t.Errorf("the model was not shown %q:\n%s", want, user)
		}
	}
	if !strings.Contains(system, "one per line") || !strings.Contains(system, "Do not propose names under any other domain") {
		t.Errorf("instructions: %s", system)
	}
	if model.auth[len(model.auth)-1] != "Bearer proxy-token-12345678" {
		t.Errorf("the stored key was not sent: %q", model.auth[len(model.auth)-1])
	}
	// Of what it answered, only new names under the domain are asked about in DNS.
	asked := map[string]int{}
	for _, q := range strings.Fields(h.file("dnsx.queried")) {
		asked[q]++
	}
	if asked["login.other.test"] != 0 || asked["x.shop.test"] != 0 {
		t.Errorf("a name outside the domain, or taken from a URL, was queried: %v", asked)
	}
	if asked["stg-wallet.shop.test"] != 1 {
		t.Errorf("stg-wallet.shop.test queried %d times, want once", asked["stg-wallet.shop.test"])
	}
	hosts := h.assets(p.ID, "subdomain")
	for _, name := range []string{"pay-v3.shop.test", "2fa.shop.test"} {
		if a, ok := hosts[name]; !ok || a.Verification != "verified" {
			t.Errorf("%s: %+v", name, a)
		}
		if src := h.sources(p.ID, name); !strings.Contains(src, "ai-subdomains/ollama") {
			t.Errorf("%s sources: %s", name, src)
		}
	}
	for _, name := range []string{"stg-wallet.shop.test", "login.other.test", "x.shop.test"} {
		if _, ok := hosts[name]; ok {
			t.Errorf("%s was stored", name)
		}
	}
	e := h.execs(s2.ID)["ai-subdomains:shop.test"]
	if e.State != "COMPLETED" || e.Findings != 2 || !strings.Contains(e.Detail, "Ollama (local) (llama3.1:8b) was shown 4 known names and proposed 3 new ones; checked in DNS, 2 exist.") ||
		!strings.Contains(e.Detail, "of its lines were not used") {
		t.Errorf("AI step: %s findings=%d %q", e.State, e.Findings, e.Detail)
	}
	evs := strings.Join(h.events(p.ID, &s2.ID, true), "\n")
	if !strings.Contains(evs, "ASSET_DISCOVERED pay-v3.shop.test") || !strings.Contains(evs, "ASSET_DISCOVERED 2fa.shop.test") {
		t.Errorf("new names not announced:\n%s", evs)
	}
	var summary string
	_ = h.pool.QueryRow(context.Background(), `SELECT summary FROM events WHERE scan_id = $1 AND summary LIKE '%pay-v3%'`, s2.ID).Scan(&summary)
	if !strings.Contains(summary, "found by ai-subdomains (ollama)") {
		t.Errorf("the event must say who proposed the name: %q", summary)
	}
	if strings.Contains(h.logs.String(), "proxy-token-12345678") {
		t.Error("the AI key reached the log")
	}

	// ---- a provider that fails: the step is skipped, and the scan is as good as without it ----
	model.mu.Lock()
	model.status = 500
	model.mu.Unlock()
	s3 := h.scan(p.ID)
	e = h.execs(s3.ID)["ai-subdomains:shop.test"]
	if e.State != "SKIPPED" || s3.State != "COMPLETED" || !strings.Contains(e.Detail, "gave no answer") || !strings.Contains(e.Detail, "This step is optional; the scan continues without it.") {
		t.Errorf("failing provider: step %s, scan %s, %q", e.State, s3.State, e.Detail)
	}
	for _, ev := range h.events(p.ID, &s3.ID, false) {
		if strings.HasPrefix(ev, "TOOL_FAILED") {
			t.Errorf("a failing AI provider raised %s", ev)
		}
	}
	if strings.Contains(string(s3.Stats), `"warnings": [`) {
		t.Errorf("a failing AI provider left a warning: %s", s3.Stats)
	}

	// ---- an answer with nothing usable ----
	model.mu.Lock()
	model.status, model.answer = 200, "I cannot help with that."
	model.mu.Unlock()
	s4 := h.scan(p.ID)
	if e = h.execs(s4.ID)["ai-subdomains:shop.test"]; e.State != "COMPLETED" || e.Findings != 0 || !strings.Contains(e.Detail, "proposed 0 new ones") || s4.State != "COMPLETED" {
		t.Errorf("useless answer: %s %q scan %s", e.State, e.Detail, s4.State)
	}

	// ---- switched off for a project, or the provider disabled again: nothing is sent ----
	before := model.requests()
	off := h.project("NoAI", 1, 3, []string{"quiet.test"}, nil, map[string]bool{"ai-subdomains": false})
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"www.quiet.test","input":"quiet.test","sources":["crtsh"]}`+"\n"+`{"host":"api.quiet.test","input":"quiet.test","sources":["crtsh"]}`+"\n")
	s5 := h.scan(off.ID)
	if _, planned := h.execs(s5.ID)["ai-subdomains:quiet.test"]; planned || model.requests() != before {
		t.Error("the AI step ran in a project that switched it off")
	}
	h.connectAI(srv.URL, "", false)
	s6 := h.scan(p.ID)
	if _, planned := h.execs(s6.ID)["ai-subdomains:shop.test"]; planned || model.requests() != before || s6.State != "COMPLETED" {
		t.Error("the AI step ran after the provider was disabled")
	}
}
