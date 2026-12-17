package discovery_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/watchtower-easm/watchtower/internal/discovery"
	"github.com/watchtower-easm/watchtower/internal/notify"
	"github.com/watchtower-easm/watchtower/internal/scope"
	"github.com/watchtower-easm/watchtower/internal/secretbox"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/testdb"
	"github.com/watchtower-easm/watchtower/internal/tools"
)

// harness runs scans exactly as a worker would, against replayed tool output.
type harness struct {
	t      *testing.T
	pool   *pgxpool.Pool
	q      *db.Queries
	bin    string
	box    *secretbox.Box
	runner *discovery.Runner
	logs   *bytes.Buffer
}

func newHarness(t *testing.T) *harness {
	pool := testdb.New(t)
	bin := testdb.FakeTools(t)
	box, _ := secretbox.New(bytes.Repeat([]byte{9}, 32))
	h := &harness{t: t, pool: pool, q: db.New(pool), bin: bin, box: box, logs: &bytes.Buffer{}}
	installed := map[string]tools.Installation{}
	shotsURL := testdb.FakeScreenshots(t, bin)
	for _, d := range tools.Registry() {
		installed[d.ID] = tools.Detect(context.Background(), d, bin)
		if d.ID == "screenshot" { // a service, detected by the worker
			installed[d.ID] = tools.Installation{Installed: true, Version: "158.0.8127.107"}
		}
		if !installed[d.ID].Installed {
			t.Fatalf("fake %s not detected: %+v", d.ID, installed[d.ID])
		}
		// The virtual host scan makes real connections to the addresses hosts resolve to. The tests
		// that are not about it use documentation addresses, so it is off unless a test turns it on.
		// The service scan is off as well: the tests about ports would otherwise all have to supply a report.
		if err := h.q.EnsureTool(context.Background(), db.EnsureToolParams{ID: d.ID, Enabled: d.ID != "vhost" && d.ID != "nmap", Config: []byte("{}")}); err != nil {
			t.Fatal(err)
		}
	}
	if installed["subfinder"].Version != "2.17.0" || installed["dnsx"].Version != "1.3.1" || installed["naabu"].Version != "2.8.0" || installed["httpx"].Version != "1.13.1" {
		t.Fatalf("versions: %+v", installed)
	}
	h.runner = &discovery.Runner{Pool: pool, Q: h.q, Box: box, Log: slog.New(slog.NewJSONHandler(io.MultiWriter(h.logs), nil)),
		Installed: func() map[string]tools.Installation { return installed },
		Cfg:       discovery.Config{BinDir: bin, ToolTimeout: 20 * time.Second, MaxToolsPerScan: 2, MaxHostsPerScan: 1000, ToolDataDir: t.TempDir(), CrtshURL: testdb.FakeCrtsh(t, bin), SubdomainCenterURL: testdb.FakeSubdomainCenter(t, bin), WaybackURL: testdb.FakeWayback(t, bin), ScreenshotURL: shotsURL}}
	return h
}

func (h *harness) project(name string, intrusive int32, misses int32, targets []string, exclusions []string, toolsOn map[string]bool) db.Project {
	h.t.Helper()
	ctx := context.Background()
	p, err := h.q.CreateProject(ctx, db.CreateProjectParams{ID: uuid.Must(uuid.NewV7()), Name: name, Slug: strings.ToLower(name), Tags: []string{},
		Timezone: "UTC", MaxIntrusiveness: intrusive, InactiveAfterMisses: misses})
	if err != nil {
		h.t.Fatal(err)
	}
	for _, v := range targets {
		typ := "root_domain"
		if strings.Count(v, ".") > 1 {
			typ = "subdomain"
		}
		if err := h.q.InsertTarget(ctx, db.InsertTargetParams{ID: uuid.Must(uuid.NewV7()), ProjectID: p.ID, Type: typ, Value: v, IncludeSubdomains: true}); err != nil {
			h.t.Fatal(err)
		}
	}
	for _, v := range exclusions {
		// As the API stores them: an address, a range, a name pattern or a domain.
		e, err := scope.ParseExclusion(v)
		if err != nil {
			h.t.Fatalf("exclusion %q: %v", v, err)
		}
		if err := h.q.InsertExclusion(ctx, db.InsertExclusionParams{ID: uuid.Must(uuid.NewV7()), ProjectID: p.ID, Kind: e.Kind, Value: e.Value}); err != nil {
			h.t.Fatal(err)
		}
	}
	for id, on := range toolsOn {
		if err := h.q.InsertProjectTool(ctx, db.InsertProjectToolParams{ProjectID: p.ID, ToolID: id, Enabled: on}); err != nil {
			h.t.Fatal(err)
		}
	}
	return p
}

// scan queues, claims, runs and finalizes one scan and returns its final row.
func (h *harness) scan(projectID uuid.UUID) db.GetScanRow {
	h.t.Helper()
	ctx := context.Background()
	p, _ := h.q.GetProject(ctx, projectID)
	if _, err := h.q.CreateScan(ctx, db.CreateScanParams{ID: uuid.Must(uuid.NewV7()), ProjectID: projectID, Trigger: "manual",
		IsBaseline: !p.BaselineDone, TimeoutSeconds: 120, MaxAttempts: 2}); err != nil {
		h.t.Fatalf("create scan: %v", err)
	}
	claimed, err := h.q.ClaimScan(ctx, db.ClaimScanParams{WorkerID: "test-worker", LeaseSeconds: 60, MaxRunning: 10})
	if err != nil {
		h.t.Fatalf("claim: %v", err)
	}
	out := h.runner.Run(ctx, claimed)
	owned, err := h.runner.Finalize(ctx, claimed, "test-worker", out)
	if err != nil || !owned {
		h.t.Fatalf("finalize: owned=%v err=%v", owned, err)
	}
	row, err := h.q.GetScan(ctx, claimed.ID)
	if err != nil {
		h.t.Fatal(err)
	}
	return row
}

func (h *harness) assets(projectID uuid.UUID, typ string) map[string]db.Asset {
	h.t.Helper()
	rows, err := h.pool.Query(context.Background(), `SELECT id, value, status, verification, scope_status, missed_checks, attributes FROM assets WHERE project_id=$1 AND type=$2`, projectID, typ)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]db.Asset{}
	for rows.Next() {
		var a db.Asset
		if err := rows.Scan(&a.ID, &a.Value, &a.Status, &a.Verification, &a.ScopeStatus, &a.MissedChecks, &a.Attributes); err != nil {
			h.t.Fatal(err)
		}
		out[a.Value] = a
	}
	return out
}

// events returns "TYPE asset-value" strings of one scan (or of all scans when scanID is nil), sorted.
func (h *harness) events(projectID uuid.UUID, scanID *uuid.UUID, onlyNonBaseline bool) []string {
	h.t.Helper()
	rows, err := h.q.ListEvents(context.Background(), db.ListEventsParams{ProjectID: &projectID, ScanID: scanID, RowLimit: 1000})
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, e := range rows {
		if onlyNonBaseline && e.Baseline {
			continue
		}
		out = append(out, strings.TrimSpace(e.Type+" "+e.AssetValue))
	}
	sort.Strings(out)
	return out
}

func (h *harness) one(query string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func (h *harness) execs(scanID uuid.UUID) map[string]db.ToolExecution {
	h.t.Helper()
	rows, err := h.q.ListToolExecutions(context.Background(), scanID)
	if err != nil {
		h.t.Fatal(err)
	}
	out := map[string]db.ToolExecution{}
	for _, e := range rows {
		out[e.ToolID+":"+e.Input] = e
	}
	return out
}

func rec(host string, kv ...string) string {
	m := map[string]any{"host": host, "status_code": "NOERROR"}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = strings.Split(kv[i+1], ",")
	}
	b, _ := json.Marshal(m)
	return strings.Replace(string(b), `"host": "`, `"host":"`, 1) + "\n"
}

func nx(host string) string {
	return fmt.Sprintf(`{"host":"%s","status_code":"NXDOMAIN","status_code_raw":3}`+"\n", host)
}

func wantEq(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s:\n  got:  %v\n  want: %v", what, got, want)
	}
}

// The central scenario: baseline, then changes over several scans, then failure handling.
func TestScanLifecycleAndChangeDetection(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.project("Acme", 1, 2, []string{"acme.test"}, []string{"legacy.acme.test"}, nil)
	// A channel that should receive changes but not the baseline.
	chID := uuid.Must(uuid.NewV7())
	sealed, _ := h.box.Seal([]byte("https://chat.example.com/hooks/x"), "channel:"+chID.String())
	if _, err := h.q.CreateChannel(ctx, db.CreateChannelParams{ID: chID, Kind: "mattermost", Name: "ops", Enabled: true, Config: []byte("{}"),
		Secret: sealed, EventTypes: []string{}, MinSeverity: "low", VulnMinSeverity: "medium"}); err != nil {
		t.Fatal(err)
	}
	// A stored API key, to check how it reaches the tool.
	keyBlob, _ := h.box.Seal([]byte(`["SHODAN-KEY-0123456789"]`), "credential:shodan")
	if err := h.q.UpsertCredential(ctx, db.UpsertCredentialParams{ID: uuid.Must(uuid.NewV7()), Provider: "shodan", Secret: keyBlob, KeyCount: 1}); err != nil {
		t.Fatal(err)
	}

	// ---- scan 1: baseline ----
	testdb.Put(t, h.bin, "subfinder.jsonl", strings.Join([]string{
		`{"host":"www.acme.test","input":"acme.test","sources":["crtsh","anubis"]}`,
		`{"host":"API.acme.test.","input":"acme.test","sources":["crtsh"]}`,         // needs canonicalisation
		`{"host":"api.acme.test","input":"acme.test","sources":["crtsh"]}`,          // duplicate after canonicalisation
		`{"host":"*.wild.acme.test","input":"acme.test","sources":["crtsh"]}`,       // wildcard certificate name
		`{"host":"old.legacy.acme.test","input":"acme.test","sources":["crtsh"]}`,   // excluded by the project
		`{"host":"www.other-company.test","input":"acme.test","sources":["crtsh"]}`, // outside the requested domain
		`{"host":"<script>alert(1)</script>.acme.test","input":"acme.test","sources":["crtsh"]}`,
		`{"host":"ghost.acme.test","input":"acme.test","sources":["anubis"]}`, // known to a passive source, never resolves
		`this line is not JSON`,
		`{"nohost":true}`,
	}, "\n")+"\n")
	testdb.Put(t, h.bin, "subfinder.stderr", "[ERR] shodan rejected key SHODAN-KEY-0123456789\n")
	testdb.Put(t, h.bin, "brute.jsonl", rec("mail.acme.test", "a", "192.0.2.25")+rec("www.acme.test", "a", "192.0.2.10"))
	records := rec("acme.test", "a", "192.0.2.10", "mx", "mail.acme.test", "txt", "v=spf1 -all") +
		rec("www.acme.test", "a", "192.0.2.10", "aaaa", "2001:DB8::10") +
		rec("api.acme.test", "a", "192.0.2.20", "cname", "acme.cdn-provider.test") +
		rec("mail.acme.test", "a", "192.0.2.25") +
		rec("old.legacy.acme.test", "a", "192.0.2.66") // must never be requested: it is excluded
	testdb.Put(t, h.bin, "records.jsonl", records)

	s1 := h.scan(p.ID)
	if s1.State != "COMPLETED" || !s1.IsBaseline {
		t.Fatalf("scan 1: state=%s baseline=%v error=%q stats=%s\n%s", s1.State, s1.IsBaseline, s1.Error, s1.Stats, h.logs)
	}
	hosts := h.assets(p.ID, "subdomain")
	var names []string
	for n := range hosts {
		names = append(names, n)
	}
	sort.Strings(names)
	wantEq(t, "subdomains after baseline", names, []string{"acme.cdn-provider.test", "api.acme.test", "ghost.acme.test", "mail.acme.test",
		"old.legacy.acme.test", "wild.acme.test", "www.acme.test"})
	if hosts["old.legacy.acme.test"].ScopeStatus != "excluded" || hosts["old.legacy.acme.test"].Verification != "unverified" {
		t.Errorf("excluded host must be stored as excluded and never resolved: %+v", hosts["old.legacy.acme.test"])
	}
	if hosts["acme.cdn-provider.test"].ScopeStatus != "out_of_scope" || hosts["acme.cdn-provider.test"].Verification != "unverified" {
		t.Errorf("third-party CNAME target must stay out of scope and unresolved: %+v", hosts["acme.cdn-provider.test"])
	}
	for _, v := range []string{"www.acme.test", "api.acme.test", "mail.acme.test"} {
		if hosts[v].Verification != "verified" || hosts[v].ScopeStatus != "in_scope" {
			t.Errorf("%s should be verified and in scope: %+v", v, hosts[v])
		}
	}
	if hosts["ghost.acme.test"].Verification != "unverified" || hosts["ghost.acme.test"].Status != "active" {
		t.Errorf("a name only a passive source knows stays unverified: %+v", hosts["ghost.acme.test"])
	}
	// Nothing outside the scope was sent to dnsx.
	argvAndInput, _ := os.ReadFile(filepath.Join(h.bin, "dnsx.argv"))
	if strings.Contains(string(argvAndInput), "legacy") || strings.Contains(string(argvAndInput), "cdn-provider") {
		t.Error("out-of-scope names leaked into a dnsx command line")
	}
	// Source attribution: one asset, every independent source kept.
	if n := h.one(`SELECT count(*) FROM asset_sources s JOIN assets a ON a.id=s.asset_id WHERE a.value='www.acme.test' AND a.project_id=$1`, p.ID); n != 4 {
		t.Errorf("www.acme.test should have 4 sources (subfinder/crtsh, subfinder/anubis, dnsx-bruteforce, dnsx), got %d", n)
	}
	if n := h.one(`SELECT count(*) FROM assets WHERE project_id=$1 AND value='api.acme.test'`, p.ID); n != 1 {
		t.Errorf("duplicate hostnames must collapse into one asset, got %d", n)
	}
	recs := h.assets(p.ID, "dns_record")
	for _, v := range []string{"acme.test A 192.0.2.10", "acme.test MX mail.acme.test", "acme.test TXT v=spf1 -all", "www.acme.test AAAA 2001:db8::10",
		"api.acme.test CNAME acme.cdn-provider.test", "api.acme.test A 192.0.2.20"} {
		if _, ok := recs[v]; !ok {
			t.Errorf("missing DNS record %q; have %d records", v, len(recs))
		}
	}
	ips := h.assets(p.ID, "ip_address")
	if ips["192.0.2.10"].ScopeStatus != "out_of_scope" || len(ips) != 4 {
		t.Errorf("resolved addresses are recorded but not authorized by association: %d %+v", len(ips), ips["192.0.2.10"])
	}
	if n := h.one(`SELECT count(*) FROM asset_relationships r JOIN assets a ON a.id=r.from_asset_id WHERE a.project_id=$1 AND r.type='resolves_to'`, p.ID); n < 4 {
		t.Errorf("resolves_to relationships: %d", n)
	}
	ex := h.execs(s1.ID)
	sub := ex["subfinder:acme.test"]
	if sub.State != "COMPLETED" || sub.Findings != 6 || sub.Rejected != 4 || sub.ToolVersion != "2.17.0" {
		t.Errorf("subfinder execution: state=%s findings=%d rejected=%d version=%q", sub.State, sub.Findings, sub.Rejected, sub.ToolVersion)
	}
	// The API key went through the 0600 provider file, not argv or the environment, and is scrubbed from stored stderr.
	argv, _ := os.ReadFile(filepath.Join(h.bin, "subfinder.argv"))
	env, _ := os.ReadFile(filepath.Join(h.bin, "subfinder.env"))
	pc, _ := os.ReadFile(filepath.Join(h.bin, "provider-config.seen"))
	mode, _ := os.ReadFile(filepath.Join(h.bin, "provider-config.mode"))
	if strings.Contains(string(argv), "SHODAN-KEY") || strings.Contains(string(env), "SHODAN-KEY") {
		t.Error("API key exposed in argv or environment")
	}
	if !strings.Contains(string(pc), `"SHODAN-KEY-0123456789"`) || strings.TrimSpace(string(mode)) != "600" {
		t.Errorf("provider config: %q mode %q", pc, mode)
	}
	if strings.Contains(sub.StderrTail, "SHODAN-KEY") || !strings.Contains(sub.StderrTail, "[REDACTED]") {
		t.Errorf("stored stderr must have the key redacted: %q", sub.StderrTail)
	}
	if strings.Contains(h.logs.String(), "SHODAN-KEY") {
		t.Error("API key found in worker logs")
	}
	// Baseline: events are recorded as baseline and nothing is queued for notification.
	if nb := h.events(p.ID, &s1.ID, true); len(nb) != 1 || nb[0] != "SCAN_COMPLETED" {
		t.Errorf("non-baseline events in the baseline scan: %v", nb)
	}
	// Excluded names are stored but never announced: 5 events, none for old.legacy.acme.test.
	if n := h.one(`SELECT count(*) FROM events WHERE project_id=$1 AND baseline AND type='ASSET_DISCOVERED'`, p.ID); n != 5 {
		t.Errorf("baseline ASSET_DISCOVERED events: %d, want 5", n)
	}
	if n := h.one(`SELECT count(*) FROM events e JOIN assets a ON a.id=e.asset_id WHERE a.value='old.legacy.acme.test'`); n != 0 {
		t.Errorf("an excluded name produced %d events", n)
	}
	if n := h.one(`SELECT count(*) FROM notification_deliveries`); n != 0 {
		t.Errorf("the baseline must not notify, found %d deliveries", n)
	}

	// ---- scan 2: a new subdomain, a moved address, a vanished host ----
	testdb.Put(t, h.bin, "subfinder.stderr", "")
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"www.acme.test","input":"acme.test","sources":["crtsh"]}`+"\n"+
		`{"host":"staging.acme.test","input":"acme.test","sources":["crtsh"]}`+"\n")
	records2 := rec("acme.test", "a", "192.0.2.10", "mx", "mail.acme.test", "txt", "v=spf1 -all") +
		rec("www.acme.test", "a", "192.0.2.10", "aaaa", "2001:db8::10") +
		rec("api.acme.test", "a", "192.0.2.99", "cname", "acme.cdn-provider.test") + // moved
		rec("staging.acme.test", "a", "192.0.2.40")
	testdb.Put(t, h.bin, "records.jsonl", records2)
	testdb.Put(t, h.bin, "nxdomain.jsonl", nx("mail.acme.test"))
	testdb.Put(t, h.bin, "brute.jsonl", rec("www.acme.test", "a", "192.0.2.10"))

	s2 := h.scan(p.ID)
	if s2.State != "COMPLETED" || s2.IsBaseline {
		t.Fatalf("scan 2: %s baseline=%v %s", s2.State, s2.IsBaseline, s2.Stats)
	}
	wantEq(t, "scan 2 events", h.events(p.ID, &s2.ID, true), []string{
		"ASSET_DISCOVERED staging.acme.test",
		"ASSET_VERIFIED staging.acme.test",
		"DNS_RECORD_ADDED api.acme.test A 192.0.2.99",
		"IP_ADDRESS_CHANGED api.acme.test",
		"SCAN_COMPLETED",
	})
	hosts = h.assets(p.ID, "subdomain")
	// One NXDOMAIN is below the project's threshold of 2: not inactive yet.
	if hosts["mail.acme.test"].Status != "active" || hosts["mail.acme.test"].MissedChecks != 1 {
		t.Errorf("mail after one miss: %+v", hosts["mail.acme.test"])
	}
	// Silence from a passive source and from DNS (no NXDOMAIN) is not evidence: ghost is untouched.
	if hosts["ghost.acme.test"].Status != "active" || hosts["ghost.acme.test"].MissedChecks != 0 {
		t.Errorf("ghost must be unaffected by silence: %+v", hosts["ghost.acme.test"])
	}
	var body string
	var count int
	if err := h.pool.QueryRow(ctx, `SELECT body, event_count FROM notification_deliveries WHERE scan_id=$1`, s2.ID).Scan(&body, &count); err != nil {
		t.Fatalf("scan 2 should queue exactly one notification: %v", err)
	}
	if count != 3 || !strings.Contains(body, "New subdomain staging.acme.test") || !strings.Contains(body, "api.acme.test now resolves to 192.0.2.20, 192.0.2.99 (was 192.0.2.20)") ||
		strings.Contains(body, "SHODAN") || strings.Contains(body, "SCAN_COMPLETED") {
		t.Errorf("notification (count=%d):\n%s", count, body)
	}

	// ---- scan 3: same picture again → second miss confirms removals; nothing is announced twice ----
	s3 := h.scan(p.ID)
	wantEq(t, "scan 3 events", h.events(p.ID, &s3.ID, true), []string{
		"ASSET_INACTIVE mail.acme.test",
		"DNS_RECORD_REMOVED api.acme.test A 192.0.2.20",
		"IP_ADDRESS_CHANGED api.acme.test",
		"SCAN_COMPLETED",
	})
	hosts = h.assets(p.ID, "subdomain")
	if hosts["mail.acme.test"].Status != "inactive" {
		t.Errorf("mail must be inactive after two confirmed misses: %+v", hosts["mail.acme.test"])
	}
	if h.assets(p.ID, "dns_record")["mail.acme.test A 192.0.2.25"].Status != "inactive" {
		t.Error("records of an inactive host must be inactive too")
	}
	if n := h.one(`SELECT count(*) FROM assets WHERE project_id=$1`, p.ID); n == 0 || h.one(`SELECT count(*) FROM assets WHERE project_id=$1 AND value='mail.acme.test'`, p.ID) != 1 {
		t.Error("inactive assets must be kept, not deleted")
	}
	if n := h.one(`SELECT count(*) FROM events WHERE project_id=$1 AND type='ASSET_DISCOVERED' AND NOT baseline`, p.ID); n != 1 {
		t.Errorf("staging.acme.test must be announced once, got %d ASSET_DISCOVERED events", n)
	}

	// ---- scan 4: the resolver is broken. This must not look like the attack surface vanishing. ----
	testdb.Put(t, h.bin, "dnsx.fail", "1")
	before := h.one(`SELECT count(*) FROM assets WHERE project_id=$1 AND status='active'`, p.ID)
	s4 := h.scan(p.ID)
	if s4.State != "PARTIALLY_COMPLETED" {
		t.Errorf("scan 4 state: %s (%s)", s4.State, s4.Error)
	}
	if after := h.one(`SELECT count(*) FROM assets WHERE project_id=$1 AND status='active'`, p.ID); after != before {
		t.Errorf("a failed resolution step changed asset status: %d active before, %d after", before, after)
	}
	if n := h.one(`SELECT COALESCE(sum(missed_checks),0) FROM assets WHERE project_id=$1 AND status='active'`, p.ID); n != 0 {
		t.Errorf("a failed run must not count misses, found %d", n)
	}
	ev4 := h.events(p.ID, &s4.ID, true)
	if !contains(ev4, "TOOL_FAILED") || contains(ev4, "ASSET_INACTIVE www.acme.test") || containsPrefix(ev4, "DNS_RECORD_REMOVED") {
		t.Errorf("scan 4 events: %v", ev4)
	}
	ex4 := h.execs(s4.ID)
	if ex4["dnsx:resolve hostnames"].State != "FAILED" || ex4["dnsx:confirm missing names"].State != "SKIPPED" {
		t.Errorf("scan 4 executions: records=%s liveness=%s", ex4["dnsx:resolve hostnames"].State, ex4["dnsx:confirm missing names"].State)
	}
	testdb.Put(t, h.bin, "dnsx.fail", "")

	// ---- scan 5: the resolver "works" but returns nothing at all → treated as failure, not mass removal ----
	testdb.Put(t, h.bin, "records.jsonl", "\n")
	testdb.Put(t, h.bin, "nxdomain.jsonl", nx("www.acme.test")+nx("api.acme.test")+nx("staging.acme.test")+nx("acme.test"))
	s5 := h.scan(p.ID)
	if s5.State != "PARTIALLY_COMPLETED" || !strings.Contains(string(s5.Stats), "resolver failure") {
		t.Errorf("scan 5: %s %s", s5.State, s5.Stats)
	}
	if after := h.one(`SELECT count(*) FROM assets WHERE project_id=$1 AND status='active'`, p.ID); after != before {
		t.Errorf("an empty resolver answer changed asset status: %d → %d", before, after)
	}

	// ---- scan 6: mail is back ----
	testdb.Put(t, h.bin, "records.jsonl", records2+rec("mail.acme.test", "a", "192.0.2.25"))
	testdb.Put(t, h.bin, "nxdomain.jsonl", "")
	s6 := h.scan(p.ID)
	wantEq(t, "scan 6 events", h.events(p.ID, &s6.ID, true), []string{
		"ASSET_REDISCOVERED mail.acme.test",
		"DNS_RECORD_ADDED mail.acme.test A 192.0.2.25",
		"SCAN_COMPLETED",
	})
	if n := h.one(`SELECT count(*) FROM observations WHERE project_id=$1`, p.ID); n < 20 {
		t.Errorf("historical observations should accumulate across scans, found %d", n)
	}
	if n := h.one(`SELECT count(DISTINCT scan_id) FROM observations WHERE project_id=$1`, p.ID); n != 6 {
		t.Errorf("observations should exist for all 6 scans, found %d", n)
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func containsPrefix(list []string, p string) bool {
	for _, x := range list {
		if strings.HasPrefix(x, p) {
			return true
		}
	}
	return false
}

func TestWildcardDNSDoesNotCreatePhantomAssets(t *testing.T) {
	h := newHarness(t)
	p := h.project("Wild", 1, 3, []string{"wild.test"}, nil, nil)
	testdb.Put(t, h.bin, "wildcard.jsonl", `{"host":"HOST","a":["192.0.2.200"],"status_code":"NOERROR"}`+"\n")
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"anything.wild.test","input":"wild.test","sources":["crtsh"]}`+"\n"+
		`{"host":"real.wild.test","input":"wild.test","sources":["crtsh"]}`+"\n")
	// Brute force "finds" every word because of the wildcard; only "real" has its own address.
	testdb.Put(t, h.bin, "brute.jsonl", rec("www.wild.test", "a", "192.0.2.200")+rec("api.wild.test", "a", "192.0.2.200")+rec("real.wild.test", "a", "192.0.2.201"))
	testdb.Put(t, h.bin, "records.jsonl", rec("wild.test", "a", "192.0.2.200")+rec("anything.wild.test", "a", "192.0.2.200")+rec("real.wild.test", "a", "192.0.2.201"))
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("state %s: %s", s.State, s.Stats)
	}
	hosts := h.assets(p.ID, "subdomain")
	if _, ok := hosts["www.wild.test"]; ok {
		t.Error("a brute-force hit that only matches the wildcard answer must not become an asset")
	}
	if hosts["real.wild.test"].Verification != "verified" {
		t.Errorf("a name with its own address is real: %+v", hosts["real.wild.test"])
	}
	a := hosts["anything.wild.test"]
	if a.Verification != "verified" || !strings.Contains(strings.ReplaceAll(string(a.Attributes), " ", ""), `"wildcard_match":true`) {
		t.Errorf("a name a passive source reported is verified even though it matches the wildcard answer, and is flagged: %+v %s", a, a.Attributes)
	}
	// It still shows where it points.
	if wp := h.profile(p.ID, "anything.wild.test"); strings.Join(wp.Ips, ",") != "192.0.2.200" {
		t.Errorf("wildcard match should keep its addresses: %+v", wp)
	}
	root := h.assets(p.ID, "root_domain")["wild.test"]
	if !strings.Contains(strings.ReplaceAll(string(root.Attributes), " ", ""), `"wildcard_dns":true`) || root.Verification != "verified" {
		t.Errorf("root domain: %s %s", root.Verification, root.Attributes)
	}
	if ex := h.execs(s.ID)["dnsx-bruteforce:wild.test"]; ex.Findings != 1 || ex.Rejected != 2 {
		t.Errorf("brute force: findings=%d rejected=%d", ex.Findings, ex.Rejected)
	}
}

func TestPassiveOnlyProjectSendsNoDNSQueries(t *testing.T) {
	h := newHarness(t)
	p := h.project("Passive", 0, 3, []string{"quiet.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"a.quiet.test","input":"quiet.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("a.quiet.test", "a", "192.0.2.1"))
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("state %s %s", s.State, s.Error)
	}
	ex := h.execs(s.ID)
	if len(ex) != 3 || ex["subfinder:quiet.test"].State != "COMPLETED" || ex["crtsh:quiet.test"].State != "COMPLETED" || ex["wayback:quiet.test"].State != "COMPLETED" {
		t.Errorf("a passive-only project may only run passive tools: %v", ex)
	}
	if _, err := os.Stat(filepath.Join(h.bin, "dnsx.argv")); err == nil {
		t.Error("dnsx was executed for a passive-only project")
	}
	if a := h.assets(p.ID, "subdomain")["a.quiet.test"]; a.Verification != "unverified" || a.Status != "active" {
		t.Errorf("asset: %+v", a)
	}
}

func TestDisabledToolsAndFailures(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	// Per-project: subfinder off. Brute force and dnsx still give a result.
	p := h.project("NoSub", 1, 3, []string{"part.test"}, nil, map[string]bool{"subfinder": false, "dnsx": true, "dnsx-bruteforce": true})
	testdb.Put(t, h.bin, "brute.jsonl", rec("www.part.test", "a", "192.0.2.1"))
	testdb.Put(t, h.bin, "records.jsonl", rec("part.test", "a", "192.0.2.1")+rec("www.part.test", "a", "192.0.2.1"))
	s := h.scan(p.ID)
	ex := h.execs(s.ID)
	if _, ran := ex["subfinder:part.test"]; ran || s.State != "COMPLETED" || h.assets(p.ID, "subdomain")["www.part.test"].Verification != "verified" {
		t.Errorf("disabling one tool must not break the module: state=%s execs=%v", s.State, ex)
	}
	// Globally: everything off → the scan fails with a clear reason rather than "completing" with nothing.
	for _, id := range []string{"subfinder", "crtsh", "wayback", "amass", "dnsx", "dnsx-bruteforce"} {
		if _, err := h.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: false, Config: []byte("{}"), ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	s = h.scan(p.ID)
	if s.State != "FAILED" || !strings.Contains(s.Error, "no discovery tool can run") {
		t.Errorf("all tools disabled: %s %q", s.State, s.Error)
	}
	if !contains(h.events(p.ID, &s.ID, false), "SCAN_FAILED") {
		t.Error("SCAN_FAILED event missing")
	}
	for _, id := range []string{"subfinder", "crtsh", "wayback", "amass", "dnsx", "dnsx-bruteforce"} {
		h.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: true, Config: []byte("{}"), ID: id})
	}
	// A tool that crashes: its findings so far are kept, the scan is partial, and it is reported.
	p2 := h.project("Crash", 1, 3, []string{"crash.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"a.crash.test","input":"crash.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "subfinder.fail", "1")
	testdb.Put(t, h.bin, "records.jsonl", rec("crash.test", "a", "192.0.2.1"))
	s = h.scan(p2.ID)
	ex = h.execs(s.ID)
	if s.State != "PARTIALLY_COMPLETED" || ex["subfinder:crash.test"].State != "FAILED" || *ex["subfinder:crash.test"].ExitCode != 2 {
		t.Errorf("crashing tool: scan=%s exec=%+v", s.State, ex["subfinder:crash.test"])
	}
	// Tool-specific project settings are honoured: an invalid stored value falls back to the default.
	if _, err := h.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: true, Config: []byte(`{"threads": 3, "resolvers": ["192.0.2.53"]}`), ID: "dnsx"}); err != nil {
		t.Fatal(err)
	}
	testdb.Put(t, h.bin, "subfinder.fail", "")
	os.Remove(filepath.Join(h.bin, "dnsx.argv"))
	h.scan(p2.ID)
	argv, _ := os.ReadFile(filepath.Join(h.bin, "dnsx.argv"))
	if !strings.Contains(string(argv), "-t 3") || !strings.Contains(string(argv), "-r 192.0.2.53") {
		t.Errorf("tool settings not applied to the command line: %s", argv)
	}
}

func TestRepeatedProcessingIsIdempotent(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.project("Idem", 1, 1, []string{"idem.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"a.idem.test","input":"idem.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("idem.test", "a", "192.0.2.1")+rec("a.idem.test", "a", "192.0.2.2"))
	h.scan(p.ID)
	h.scan(p.ID)
	assets := h.one(`SELECT count(*) FROM assets WHERE project_id=$1`, p.ID)
	sources := h.one(`SELECT count(*) FROM asset_sources s JOIN assets a ON a.id=s.asset_id WHERE a.project_id=$1`, p.ID)
	events := h.one(`SELECT count(*) FROM events WHERE project_id=$1 AND type NOT LIKE 'SCAN_%'`, p.ID)
	s3 := h.scan(p.ID)
	if a, s, e := h.one(`SELECT count(*) FROM assets WHERE project_id=$1`, p.ID),
		h.one(`SELECT count(*) FROM asset_sources s JOIN assets a ON a.id=s.asset_id WHERE a.project_id=$1`, p.ID),
		h.one(`SELECT count(*) FROM events WHERE project_id=$1 AND type NOT LIKE 'SCAN_%'`, p.ID); a != assets || s != sources || e != events {
		t.Errorf("an unchanged scan altered state: assets %d→%d, sources %d→%d, events %d→%d", assets, a, sources, s, events, e)
	}
	// A worker that crashed after finishing and is retried: running the very same scan again adds nothing.
	// (Since 17 December 2026 such a run finds its saved state gone, fails as "lost" and changes nothing;
	// in practice it cannot happen, because a stored result ends the scan for every worker.)
	if _, err := h.pool.Exec(ctx, `UPDATE scans SET state='RUNNING', worker_id='test-worker', finished_at=NULL WHERE id=$1`, s3.ID); err != nil {
		t.Fatal(err)
	}
	again, _ := h.q.GetScan(ctx, s3.ID)
	out := h.runner.Run(ctx, db.Scan{ID: again.ID, ProjectID: again.ProjectID, IsBaseline: again.IsBaseline, TimeoutSeconds: 60, Attempt: again.Attempt})
	if owned, err := h.runner.Finalize(ctx, db.Scan{ID: again.ID, ProjectID: again.ProjectID, Attempt: again.Attempt}, "test-worker", out); err != nil || !owned {
		t.Fatalf("finalize retry: %v %v", owned, err)
	}
	if e := h.one(`SELECT count(*) FROM events WHERE project_id=$1 AND type NOT LIKE 'SCAN_%'`, p.ID); e != events {
		t.Errorf("retrying a scan duplicated events: %d, want %d", e, events)
	}
	if n := h.one(`SELECT count(*) FROM events WHERE scan_id=$1 AND type='SCAN_COMPLETED'`, again.ID); n != 1 {
		t.Errorf("SCAN_COMPLETED recorded %d times for one scan", n)
	}
	// A worker that lost its lease must not overwrite the result.
	if owned, _ := h.runner.Finalize(ctx, db.Scan{ID: again.ID, ProjectID: again.ProjectID, Attempt: again.Attempt}, "another-worker", out); owned {
		t.Error("a worker that does not own the scan finalized it")
	}
}

func TestPatternExclusionsApplyToNewAndAlreadyStoredNames(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.project("Review", 1, 3, []string{"shop.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"review-fix-search.stg.shop.test","input":"shop.test","sources":["crtsh"]}`+"\n"+
		`{"host":"api.stg.shop.test","input":"shop.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "192.0.2.1")+rec("review-fix-search.stg.shop.test", "a", "192.0.2.2")+rec("api.stg.shop.test", "a", "192.0.2.3"))
	h.scan(p.ID)
	if a := h.assets(p.ID, "subdomain")["review-fix-search.stg.shop.test"]; a.ScopeStatus != "in_scope" || a.Verification != "verified" {
		t.Fatalf("before the exclusion the review host is an ordinary asset: %+v", a)
	}
	// The owner adds "review-*" afterwards, and a new review app appears.
	if err := h.q.InsertExclusion(ctx, db.InsertExclusionParams{ID: uuid.Must(uuid.NewV7()), ProjectID: p.ID, Kind: "pattern", Value: "review-*"}); err != nil {
		t.Fatal(err)
	}
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"review-new-feature.stg.shop.test","input":"shop.test","sources":["crtsh"]}`+"\n"+
		`{"host":"api.stg.shop.test","input":"shop.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "192.0.2.1")+rec("api.stg.shop.test", "a", "192.0.2.3")+
		rec("review-fix-search.stg.shop.test", "a", "192.0.2.2")+rec("review-new-feature.stg.shop.test", "a", "192.0.2.9"))
	os.Remove(filepath.Join(h.bin, "dnsx.argv"))
	s2 := h.scan(p.ID)
	hosts := h.assets(p.ID, "subdomain")
	if hosts["review-fix-search.stg.shop.test"].ScopeStatus != "excluded" {
		t.Errorf("an already stored name must become excluded: %+v", hosts["review-fix-search.stg.shop.test"])
	}
	if a := hosts["review-new-feature.stg.shop.test"]; a.ScopeStatus != "excluded" || a.Verification != "unverified" {
		t.Errorf("a new matching name is stored as excluded and never resolved: %+v", a)
	}
	if hosts["api.stg.shop.test"].ScopeStatus != "in_scope" {
		t.Errorf("non-matching names stay in scope: %+v", hosts["api.stg.shop.test"])
	}
	wantEq(t, "events of the scan after the exclusion", h.events(p.ID, &s2.ID, true), []string{"SCAN_COMPLETED"})
	argv, _ := os.ReadFile(filepath.Join(h.bin, "dnsx.argv"))
	_ = argv // hostnames travel on stdin; the replay script only answers for names it is asked about
	if n := h.one(`SELECT count(*) FROM observations o JOIN assets a ON a.id=o.asset_id WHERE o.scan_id=$1 AND o.tool_id='dnsx' AND a.value LIKE 'review-%'`, s2.ID); n != 0 {
		t.Errorf("excluded names were resolved in %d observations", n)
	}
}

func (h *harness) profile(projectID uuid.UUID, host string) db.HostProfile {
	h.t.Helper()
	var id uuid.UUID
	if err := h.pool.QueryRow(context.Background(), `SELECT id FROM assets WHERE project_id=$1 AND value=$2 AND type IN ('subdomain','root_domain','ip_address')`, projectID, host).Scan(&id); err != nil {
		h.t.Fatalf("asset %s: %v", host, err)
	}
	p, err := h.q.GetHostProfile(context.Background(), id)
	if err != nil {
		h.t.Fatalf("profile of %s: %v", host, err)
	}
	return p
}

func TestActiveProbingPortsHTTPAndCDN(t *testing.T) {
	h := newHarness(t)
	p := h.project("Probe", 2, 3, []string{"corp.test"}, []string{"skip.corp.test"}, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", strings.Join([]string{
		`{"host":"web.corp.test","input":"corp.test","sources":["crtsh"]}`,
		`{"host":"edge.corp.test","input":"corp.test","sources":["crtsh"]}`,
		`{"host":"intranet.corp.test","input":"corp.test","sources":["crtsh"]}`,
		`{"host":"skip.corp.test","input":"corp.test","sources":["crtsh"]}`,
		`{"host":"ghost.corp.test","input":"corp.test","sources":["crtsh"]}`,
	}, "\n")+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.5")+rec("web.corp.test", "a", "203.0.113.10")+
		`{"host":"edge.corp.test","a":["104.16.0.1"],"cdn":true,"cdn-name":"cloudflare","status_code":"NOERROR"}`+"\n"+
		rec("intranet.corp.test", "a", "10.20.30.40")+rec("skip.corp.test", "a", "203.0.113.66"))
	testdb.Put(t, h.bin, "naabu.jsonl", strings.Join([]string{
		`{"host":"web.corp.test","ip":"203.0.113.10","port":80,"protocol":"tcp"}`,
		`{"host":"web.corp.test","ip":"203.0.113.10","port":5432,"protocol":"tcp"}`,
		`{"host":"web.corp.test","ip":"203.0.113.10","port":8080,"protocol":"tcp"}`,
		`{"host":"edge.corp.test","ip":"104.16.0.1","port":443,"protocol":"tcp"}`,     // must never be asked for
		`{"host":"intranet.corp.test","ip":"10.20.30.40","port":22,"protocol":"tcp"}`, // must never be asked for
		`{"host":"other.example.org","ip":"198.51.100.1","port":22,"protocol":"tcp"}`,
	}, "\n")+"\n")
	testdb.Put(t, h.bin, "httpx.jsonl", strings.Join([]string{
		`{"input":"web.corp.test","url":"http://web.corp.test","status_code":200,"title":"Corp <script>alert(1)</script> Shop","webserver":"nginx/1.30.6","tech":["Nginx:1.30.6","PHP:8.3.1","WordPress:6.5"],"host_ip":"203.0.113.10","failed":false}`,
		`{"input":"web.corp.test:8080","url":"http://web.corp.test:8080","status_code":401,"title":"Admin","webserver":"nginx/1.30.6","tech":["Nginx:1.30.6"],"failed":false}`,
		`{"input":"edge.corp.test","url":"https://edge.corp.test","status_code":403,"title":"Attention Required","cdn":true,"cdn_name":"cloudflare","tech":["Cloudflare"],"failed":false}`,
	}, "\n")+"\n")

	s1 := h.scan(p.ID)
	if s1.State != "COMPLETED" {
		t.Fatalf("scan 1: %s %s %s\n%s", s1.State, s1.Error, s1.Stats, h.logs)
	}
	ex := h.execs(s1.ID)
	if ex["naabu:scan open ports"].State != "COMPLETED" || ex["httpx:probe HTTP"].State != "COMPLETED" {
		t.Fatalf("probe executions: %+v / %+v", ex["naabu:scan open ports"], ex["httpx:probe HTTP"])
	}
	// What was scanned: only the direct, public, in-scope hosts. Not the CDN host, not the internal one, not the excluded one, not the unresolved one.
	nt, _ := os.ReadFile(filepath.Join(h.bin, "naabu.targets"))
	if got := strings.Fields(string(nt)); strings.Join(got, ",") != "203.0.113.5,203.0.113.10" {
		t.Errorf("port-scan targets = %v; want only the addresses of corp.test and web.corp.test", got)
	}
	ht, _ := os.ReadFile(filepath.Join(h.bin, "httpx.targets"))
	if got := strings.Fields(string(ht)); strings.Join(got, ",") != "corp.test,edge.corp.test,web.corp.test,web.corp.test:8080" {
		t.Errorf("HTTP targets = %v (the open web port must be added, the PostgreSQL port must not)", got)
	}
	web := h.profile(p.ID, "web.corp.test")
	if strings.Join(web.Ips, ",") != "203.0.113.10" || !web.CdnChecked || web.CdnName != "" {
		t.Errorf("web addresses: %+v", web)
	}
	if fmt.Sprint(web.Ports) != "[80 5432 8080]" || web.PortsCheckedAt == nil {
		t.Errorf("web ports: %v", web.Ports)
	}
	if web.HttpUp == nil || !*web.HttpUp || *web.HttpStatus != 200 || web.HttpUrl != "http://web.corp.test" || web.HttpServer != "nginx/1.30.6" {
		t.Errorf("web http: up=%v status=%v url=%q server=%q", web.HttpUp, web.HttpStatus, web.HttpUrl, web.HttpServer)
	}
	if strings.Join(web.Tech, ",") != "Nginx 1.30.6,PHP 8.3.1,WordPress 6.5" {
		t.Errorf("web tech: %v", web.Tech)
	}
	if strings.Join(web.Services, ",") != "http,http-alt,nginx,php,postgresql,wordpress" {
		t.Errorf("web services (for filtering): %v", web.Services)
	}
	if !strings.Contains(string(web.HttpEndpoints), "web.corp.test:8080") || !strings.Contains(string(web.HttpEndpoints), "401") {
		t.Errorf("web endpoints: %s", web.HttpEndpoints)
	}
	edge := h.profile(p.ID, "edge.corp.test")
	if edge.CdnName != "cloudflare" || len(edge.Ports) != 0 || edge.PortsCheckedAt != nil || !strings.Contains(edge.PortsSkipped, "behind cloudflare") {
		t.Errorf("a host behind a CDN must not be port-scanned: %+v", edge)
	}
	if edge.HttpUp == nil || !*edge.HttpUp || *edge.HttpStatus != 403 {
		t.Errorf("edge http: %+v", edge)
	}
	intra := h.profile(p.ID, "intranet.corp.test")
	if intra.HttpCheckedAt != nil || intra.PortsCheckedAt != nil || !strings.Contains(intra.PortsSkipped, "internal address") {
		t.Errorf("a host on an internal address must not be probed: %+v", intra)
	}
	root := h.profile(p.ID, "corp.test")
	if root.HttpUp == nil || *root.HttpUp || len(root.Ports) != 0 || root.PortsCheckedAt == nil {
		t.Errorf("root: probed, nothing open, no HTTP: %+v", root)
	}
	// The first look at a host is its baseline: no port or HTTP events.
	for _, e := range h.events(p.ID, nil, false) {
		if strings.HasPrefix(e, "PORT_") || strings.HasPrefix(e, "HTTP_") {
			t.Errorf("unexpected event on first probe: %s", e)
		}
	}
	// Filtering by service, port, CDN and HTTP state.
	ctx := context.Background()
	count := func(f db.CountAssetsParams) int64 {
		f.ProjectID = &p.ID
		n, err := h.q.CountAssets(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	str := func(v string) *string { return &v }
	yes, no := true, false
	port := int32(5432)
	if n := count(db.CountAssetsParams{Service: str("postgresql")}); n != 1 {
		t.Errorf("service=postgresql matches %d hosts, want 1", n)
	}
	if n := count(db.CountAssetsParams{Service: str("nginx")}); n != 1 {
		t.Errorf("service=nginx matches %d hosts, want 1", n)
	}
	if n := count(db.CountAssetsParams{Port: &port}); n != 1 {
		t.Errorf("port=5432 matches %d", n)
	}
	if n := count(db.CountAssetsParams{Cdn: &yes}); n != 1 {
		t.Errorf("cdn=yes matches %d", n)
	}
	if n := count(db.CountAssetsParams{Cdn: &no, HttpUp: &yes}); n != 1 {
		t.Errorf("direct and up matches %d", n)
	}
	if n := count(db.CountAssetsParams{Search: str("203.0.113.10")}); n < 1 {
		t.Errorf("search by exact IP address matches %d", n)
	}
	facets, _ := h.q.ListServiceFacets(ctx, &p.ID)
	names := map[string]int32{}
	for _, f := range facets {
		names[f.Name] = f.Hosts
	}
	if names["nginx"] != 1 || names["postgresql"] != 1 || names["cloudflare"] != 1 {
		t.Errorf("service facets: %v", names)
	}

	// ---- second scan: a port opened, one closed, the site broke ----
	testdb.Put(t, h.bin, "naabu.jsonl", `{"host":"web.corp.test","ip":"203.0.113.10","port":80,"protocol":"tcp"}`+"\n"+
		`{"host":"web.corp.test","ip":"203.0.113.10","port":8080,"protocol":"tcp"}`+"\n"+
		`{"host":"web.corp.test","ip":"203.0.113.10","port":6379,"protocol":"tcp"}`+"\n")
	testdb.Put(t, h.bin, "httpx.jsonl", `{"input":"web.corp.test","url":"http://web.corp.test","status_code":503,"title":"Service Unavailable","webserver":"nginx/1.30.6","tech":["Nginx:1.30.6"],"failed":false}`+"\n"+
		`{"input":"edge.corp.test","url":"https://edge.corp.test","status_code":403,"cdn":true,"cdn_name":"cloudflare","failed":false}`+"\n")
	s2 := h.scan(p.ID)
	// Port 5432 was not found: with "inactive after 3" one scan is not enough to call it closed.
	wantEq(t, "scan 2 events", h.events(p.ID, &s2.ID, true), []string{
		"HTTP_STATUS_CHANGED web.corp.test",
		"PORT_OPENED web.corp.test",
		"SCAN_COMPLETED",
	})
	var summary string
	h.pool.QueryRow(ctx, `SELECT summary FROM events WHERE scan_id=$1 AND type='PORT_OPENED'`, s2.ID).Scan(&summary)
	if summary != "Port 6379 is now open on web.corp.test (usually redis)" {
		t.Errorf("PORT_OPENED summary: %q", summary)
	}
	if w := h.profile(p.ID, "web.corp.test"); fmt.Sprint(w.Ports) != "[80 5432 6379 8080]" || *w.HttpStatus != 503 || !contains(w.Services, "redis") || string(w.PortMisses) != `{"5432": 1}` {
		t.Errorf("web after scan 2: ports=%v status=%v services=%v misses=%s", w.Ports, *w.HttpStatus, w.Services, w.PortMisses)
	}

	// ---- third scan: the scanner finds nothing at all → a scanner failure, not "everything closed" ----
	testdb.Put(t, h.bin, "naabu.jsonl", "\n")
	testdb.Put(t, h.bin, "httpx.jsonl", "\n")
	s3 := h.scan(p.ID)
	if s3.State != "PARTIALLY_COMPLETED" || !strings.Contains(string(s3.Stats), "scanner failure") || !strings.Contains(string(s3.Stats), "probe failure") {
		t.Errorf("scan 3: %s %s", s3.State, s3.Stats)
	}
	if w := h.profile(p.ID, "web.corp.test"); fmt.Sprint(w.Ports) != "[80 5432 6379 8080]" || !*w.HttpUp || string(w.PortMisses) != `{"5432": 1}` || w.HttpMisses != 0 {
		t.Errorf("an empty probe result must not wipe what is known, nor count as a miss: ports=%v up=%v misses=%s http_misses=%d", w.Ports, *w.HttpUp, w.PortMisses, w.HttpMisses)
	}
	for _, e := range h.events(p.ID, &s3.ID, true) {
		if strings.HasPrefix(e, "PORT_") || strings.HasPrefix(e, "HTTP_") {
			t.Errorf("event from an empty probe: %s", e)
		}
	}
}

func TestExtraCDNRangesStopPortScans(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.project("Arvan", 2, 3, []string{"shop.test"}, nil, nil)
	// dnsx does not flag these addresses; the built-in ArvanCloud range and a custom range must.
	if _, err := h.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: true, Config: []byte(`{"extra_cdn_ranges": ["mycdn=198.51.100.0/24"]}`), ID: "dnsx"}); err != nil {
		t.Fatal(err)
	}
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"www.shop.test","input":"shop.test","sources":["crtsh"]}`+"\n"+
		`{"host":"img.shop.test","input":"shop.test","sources":["crtsh"]}`+"\n"+`{"host":"origin.shop.test","input":"shop.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "203.0.113.1")+rec("www.shop.test", "a", "185.143.233.65,185.143.234.65")+
		rec("img.shop.test", "a", "198.51.100.20")+rec("origin.shop.test", "a", "203.0.113.50"))
	testdb.Put(t, h.bin, "naabu.jsonl", `{"ip":"203.0.113.50","port":22,"protocol":"tcp"}`+"\n"+`{"ip":"185.143.233.65","port":443,"protocol":"tcp"}`+"\n")
	h.scan(p.ID)
	if w := h.profile(p.ID, "www.shop.test"); w.CdnName != "arvancloud" || w.PortsCheckedAt != nil || !strings.Contains(w.PortsSkipped, "behind arvancloud") {
		t.Errorf("www behind ArvanCloud: %+v", w)
	}
	if w := h.profile(p.ID, "img.shop.test"); w.CdnName != "mycdn" || w.PortsCheckedAt != nil {
		t.Errorf("img behind the operator-defined range: %+v", w)
	}
	if w := h.profile(p.ID, "origin.shop.test"); w.CdnName != "" || fmt.Sprint(w.Ports) != "[22]" {
		t.Errorf("origin is direct and scanned: %+v", w)
	}
	nt, _ := os.ReadFile(filepath.Join(h.bin, "naabu.targets"))
	if got := strings.Fields(string(nt)); strings.Join(got, ",") != "203.0.113.50,203.0.113.1" && strings.Join(got, ",") != "203.0.113.1,203.0.113.50" {
		t.Errorf("port-scan targets = %v; CDN addresses must not be scanned", got)
	}
}

func TestNoActiveProbingUnlessTheProjectPermitsIt(t *testing.T) {
	h := newHarness(t)
	p := h.project("DnsOnly", 1, 3, []string{"quiet.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"web.quiet.test","input":"quiet.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("quiet.test", "a", "203.0.113.1")+rec("web.quiet.test", "a", "203.0.113.2"))
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("%s %s", s.State, s.Error)
	}
	for name := range h.execs(s.ID) {
		if strings.HasPrefix(name, "naabu") || strings.HasPrefix(name, "httpx") {
			t.Errorf("active tool planned in a DNS-only project: %s", name)
		}
	}
	for _, f := range []string{"naabu.argv", "httpx.argv"} {
		if _, err := os.Stat(filepath.Join(h.bin, f)); err == nil {
			t.Errorf("%s exists: an active tool was executed without permission", f)
		}
	}
	// The address and CDN classification still come for free with DNS resolution.
	if w := h.profile(p.ID, "web.quiet.test"); strings.Join(w.Ips, ",") != "203.0.113.2" || w.HttpCheckedAt != nil || w.PortsCheckedAt != nil {
		t.Errorf("profile in a DNS-only project: %+v", w)
	}
}

func nucleiLine(host, url, id, name, severity string) string {
	return fmt.Sprintf(`{"template":"http/x/%s.yaml","template-id":"%s","info":{"name":"%s","author":["a"],"tags":["cve","rce"],"description":"Details about %s.","reference":["https://example.org/advisory"],"severity":"%s"},"type":"http","host":"%s","port":"80","scheme":"http","url":"%s","matched-at":"%s","extracted-results":["8.3.1"],"ip":"203.0.113.10","timestamp":"2026-12-07T17:02:44Z","matcher-status":true}`,
		id, id, name, name, severity, host, url, url) + "\n"
}

// The vulnerability check: templates are updated before every scan, only in-scope hosts that answer
// HTTP are checked, findings are stored and reported once, a new subdomain is announced together
// with its report, the channel's threshold decides which other findings are sent, and a finding is
// resolved only after repeated completed checks without it.
func TestVulnerabilityChecks(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.project("Vuln", 3, 2, []string{"corp.test"}, nil, nil)
	chID := uuid.Must(uuid.NewV7())
	sealed, _ := h.box.Seal([]byte("https://chat.example.com/hooks/x"), "channel:"+chID.String())
	if _, err := h.q.CreateChannel(ctx, db.CreateChannelParams{ID: chID, Kind: "mattermost", Name: "sec", Enabled: true, Config: []byte("{}"),
		Secret: sealed, EventTypes: []string{}, MinSeverity: "low", VulnMinSeverity: "high"}); err != nil {
		t.Fatal(err)
	}
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"web.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n"+
		`{"host":"intranet.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.5")+rec("web.corp.test", "a", "203.0.113.10")+
		rec("shop.corp.test", "a", "203.0.113.11")+rec("intranet.corp.test", "a", "10.20.30.40"))
	testdb.Put(t, h.bin, "httpx.jsonl", strings.Join([]string{
		`{"input":"web.corp.test","url":"http://web.corp.test","status_code":200,"title":"Web","webserver":"nginx","tech":["PHP:8.3.1"],"failed":false}`,
		`{"input":"shop.corp.test","url":"https://shop.corp.test","status_code":200,"title":"Shop","webserver":"nginx","failed":false}`,
		`{"input":"intranet.corp.test","url":"http://intranet.corp.test","status_code":200,"failed":false}`,
	}, "\n")+"\n")
	testdb.Put(t, h.bin, "nuclei.jsonl",
		nucleiLine("web.corp.test", "http://web.corp.test", "CVE-2026-0001", "PHP Remote Code Execution", "critical")+
			nucleiLine("web.corp.test", "http://web.corp.test", "exposed-config", "Exposed configuration file", "medium")+
			nucleiLine("shop.corp.test", "https://shop.corp.test", "default-login", "Default administrator login", "high")+
			nucleiLine("shop.corp.test", "https://shop.corp.test", "weird-sev", "Odd severity", "unknown"))
	// Output about a host that was never asked about must be rejected.
	testdb.Put(t, h.bin, "nuclei.extra.jsonl", nucleiLine("other.example.org", "http://other.example.org", "CVE-2026-0001", "PHP Remote Code Execution", "critical")+"not json\n")

	// ---- scan 1 (the project's first scan) ----
	s1 := h.scan(p.ID)
	if s1.State != "COMPLETED" {
		t.Fatalf("scan 1: %s %s %s\n%s", s1.State, s1.Error, s1.Stats, h.logs)
	}
	ex := h.execs(s1.ID)
	up, run := ex["nuclei:update templates"], ex["nuclei:check for vulnerabilities"]
	if up.State != "COMPLETED" || !strings.Contains(up.Detail, "Templates installed (v10.5.4)") {
		t.Errorf("template update: %s %q", up.State, up.Detail)
	}
	if run.State != "COMPLETED" || run.Findings != 2 || run.Rejected != 2 || run.ToolVersion != "3.11.1" {
		t.Errorf("nuclei run: state=%s findings=%d rejected=%d version=%s detail=%q", run.State, run.Findings, run.Rejected, run.ToolVersion, run.Detail)
	}
	if up.Seq >= run.Seq {
		t.Errorf("the update (seq %d) must come before the check (seq %d)", up.Seq, run.Seq)
	}
	calls, _ := os.ReadFile(filepath.Join(h.bin, "nuclei.calls"))
	if got := strings.Join(strings.Fields(string(calls)), ","); got != "update,scan" {
		t.Errorf("calls = %s; want the update, then the scan", got)
	}
	// Only public, in-scope hosts that answer HTTP are checked: not the root (no web server), not the internal host.
	tg, _ := os.ReadFile(filepath.Join(h.bin, "nuclei.targets"))
	if got := strings.Join(strings.Fields(string(tg)), ","); got != "http://web.corp.test" {
		t.Errorf("nuclei targets = %s", got)
	}
	argv, _ := os.ReadFile(filepath.Join(h.bin, "nuclei.argv"))
	for _, want := range []string{"-jsonl", "-duc", "-ni", "-pt http", "-etags dos,fuzz,intrusive", "-s critical,high,low,medium,unknown", "-rl 100", "-stats", "-sj", "-bs 25", "-retries 1"} {
		if !strings.Contains(string(argv), want) {
			t.Errorf("nuclei arguments lack %q: %s", want, argv)
		}
	}
	env, _ := os.ReadFile(filepath.Join(h.bin, "nuclei.env"))
	if !strings.Contains(string(env), "HOME="+h.runner.Cfg.ToolDataDir+"/nuclei\n") || !strings.Contains(string(env), "GOMEMLIMIT=") {
		t.Errorf("nuclei must run with the persistent home and a memory limit: %s", env)
	}
	if n := h.one(`SELECT count(*) FROM vulnerabilities WHERE project_id=$1 AND status='open'`, p.ID); n != 2 {
		t.Errorf("stored vulnerabilities = %d, want 2", n)
	}
	if n := h.one(`SELECT count(*) FROM vulnerabilities v JOIN assets a ON a.id=v.asset_id WHERE a.value <> 'web.corp.test'`); n != 0 {
		t.Errorf("%d findings were stored for hosts that were not checked", n)
	}
	// Reproducibility, history and coverage.
	if n := h.one(`SELECT count(*) FROM vulnerabilities WHERE templates_version='v10.5.4' AND engine_version='3.11.1'`); n != 2 {
		t.Errorf("findings must record the template and engine versions that produced them (%d of 2 do)", n)
	}
	if n := h.one(`SELECT count(*) FROM vulnerability_sightings WHERE scan_id=$1`, s1.ID); n != 2 {
		t.Errorf("sightings of scan 1 = %d, want 2", n)
	}
	if root := h.profile(p.ID, "corp.test"); root.VulnStatus != "skipped" || root.VulnDetail != "does not answer HTTP" {
		t.Errorf("the root has no web server; coverage must say so: %q %q", root.VulnStatus, root.VulnDetail)
	}
	if web := h.profile(p.ID, "web.corp.test"); web.VulnStatus != "checked" || web.VulnTemplatesVersion != "v10.5.4" || web.VulnCheckedAt == nil {
		t.Errorf("web coverage: %q %q", web.VulnStatus, web.VulnTemplatesVersion)
	}
	if !strings.Contains(run.Detail, "1 host(s), 1 web address(es) checked with templates v10.5.4") || !strings.Contains(run.Detail, "1 does not answer HTTP") {
		t.Errorf("the execution must describe its coverage: %q", run.Detail)
	}
	if st, err := h.q.GetNucleiState(ctx); err != nil || st.TemplatesVersion != "v10.5.4" || st.EngineVersion != "3.11.1" || st.UpdatedAt == nil {
		t.Errorf("nuclei state: %+v %v", st, err)
	}
	// Vulnerabilities are reported even from the first scan; the channel wants high and above only.
	var body string
	if err := h.pool.QueryRow(ctx, `SELECT body FROM notification_deliveries WHERE scan_id=$1`, s1.ID).Scan(&body); err != nil {
		t.Fatalf("scan 1 must notify about the critical finding: %v", err)
	}
	if !strings.Contains(body, "Vulnerabilities found (1)") || !strings.Contains(body, "Critical: PHP Remote Code Execution — http://web.corp.test") ||
		strings.Contains(body, "Exposed configuration") || strings.Contains(body, "New assets") {
		t.Errorf("scan 1 digest:\n%s", body)
	}

	// ---- scan 2: nothing new; templates are updated again; nothing is announced twice ----
	testdb.Put(t, h.bin, "nuclei.templates-version", "v10.5.5")
	s2 := h.scan(p.ID)
	ex = h.execs(s2.ID)
	if d := ex["nuclei:update templates"].Detail; !strings.Contains(d, "Templates updated from v10.5.4 to v10.5.5") {
		t.Errorf("second update detail: %q", d)
	}
	if n := h.one(`SELECT count(*) FROM events WHERE project_id=$1 AND type='VULNERABILITY_FOUND'`, p.ID); n != 2 {
		t.Errorf("VULNERABILITY_FOUND events after a repeat scan = %d, want 2", n)
	}
	if n := h.one(`SELECT count(*) FROM notification_deliveries WHERE scan_id=$1`, s2.ID); n != 0 {
		t.Errorf("an unchanged scan must not notify, found %d deliveries", n)
	}

	// ---- scan 3: a new subdomain appears; its alert carries the whole Nuclei report ----
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"web.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n"+
		`{"host":"shop.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n"+`{"host":"quiet.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n")
	s3 := h.scan(p.ID)
	if err := h.pool.QueryRow(ctx, `SELECT body FROM notification_deliveries WHERE scan_id=$1`, s3.ID).Scan(&body); err != nil {
		t.Fatalf("scan 3 delivery: %v\n%s", err, h.logs)
	}
	for _, want := range []string{"New subdomain shop.corp.test", "  Nuclei: 2 finding(s)", "    [high] Default administrator login — https://shop.corp.test",
		"    [info] Odd severity — https://shop.corp.test"} {
		if !strings.Contains(body, want) {
			t.Errorf("scan 3 digest lacks %q:\n%s", want, body)
		}
	}
	// A new name that does not resolve is not announced at all.
	if strings.Contains(body, "quiet.corp.test") {
		t.Errorf("a name that does not resolve was announced:\n%s", body)
	}
	if strings.Contains(body, "Vulnerabilities found") {
		t.Errorf("findings of a new subdomain belong to its alert, not to a second list:\n%s", body)
	}

	// ---- scans 4-5: the critical finding is gone; one miss is not enough, two are ----
	testdb.Put(t, h.bin, "nuclei.jsonl", nucleiLine("web.corp.test", "http://web.corp.test", "exposed-config", "Exposed configuration file", "medium")+
		nucleiLine("shop.corp.test", "https://shop.corp.test", "default-login", "Default administrator login", "high"))
	h.scan(p.ID)
	if n := h.one(`SELECT count(*) FROM vulnerabilities WHERE template_id='CVE-2026-0001' AND status='open' AND misses=1`); n != 1 {
		t.Errorf("after one miss the finding must still be open")
	}
	// An incomplete check proves nothing.
	testdb.Put(t, h.bin, "nuclei.fail", "1")
	sf := h.scan(p.ID)
	if sf.State != "PARTIALLY_COMPLETED" {
		t.Errorf("a failed vulnerability check must make the scan partially completed, got %s", sf.State)
	}
	if n := h.one(`SELECT count(*) FROM vulnerabilities WHERE template_id='CVE-2026-0001' AND status='open' AND misses=1`); n != 1 {
		t.Errorf("a failed check must not count as a miss")
	}
	testdb.Put(t, h.bin, "nuclei.fail", "")
	s5 := h.scan(p.ID)
	if n := h.one(`SELECT count(*) FROM vulnerabilities WHERE template_id='CVE-2026-0001' AND status='resolved'`); n != 1 {
		t.Errorf("after two completed checks without it the finding must be resolved")
	}
	if err := h.pool.QueryRow(ctx, `SELECT body FROM notification_deliveries WHERE scan_id=$1`, s5.ID).Scan(&body); err != nil || !strings.Contains(body, "No longer found: PHP Remote Code Execution") {
		t.Errorf("the resolution must be reported (%v):\n%s", err, body)
	}

	// ---- the update fails: the installed templates are used, with a warning ----
	testdb.Put(t, h.bin, "nuclei.update-fail", "1")
	s6 := h.scan(p.ID)
	ex = h.execs(s6.ID)
	if ex["nuclei:update templates"].State != "FAILED" || ex["nuclei:check for vulnerabilities"].State != "COMPLETED" || s6.State != "PARTIALLY_COMPLETED" ||
		!strings.Contains(string(s6.Stats), "could not be updated") {
		t.Errorf("failed update: update=%s check=%s scan=%s stats=%s", ex["nuclei:update templates"].State, ex["nuclei:check for vulnerabilities"].State, s6.State, s6.Stats)
	}
}

// Without installed templates and without a working update, nothing is checked.
func TestVulnerabilityCheckNeedsTemplates(t *testing.T) {
	h := newHarness(t)
	p := h.project("NoTpl", 3, 2, []string{"corp.test"}, nil, nil)
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.5"))
	testdb.Put(t, h.bin, "httpx.jsonl", `{"input":"corp.test","url":"http://corp.test","status_code":200,"failed":false}`+"\n")
	testdb.Put(t, h.bin, "nuclei.update-fail", "1")
	s := h.scan(p.ID)
	ex := h.execs(s.ID)
	if ex["nuclei:update templates"].State != "FAILED" || ex["nuclei:check for vulnerabilities"].State != "SKIPPED" {
		t.Errorf("update=%s check=%s", ex["nuclei:update templates"].State, ex["nuclei:check for vulnerabilities"].State)
	}
	if _, err := os.Stat(filepath.Join(h.bin, "nuclei.targets")); err == nil {
		t.Error("nuclei must not scan without templates")
	}
}

// A project at level 2 never runs Nuclei, not even the template update.
func TestNoVulnerabilityChecksUnlessTheProjectPermitsThem(t *testing.T) {
	h := newHarness(t)
	p := h.project("Lvl2", 2, 3, []string{"corp.test"}, nil, nil)
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.5"))
	testdb.Put(t, h.bin, "httpx.jsonl", `{"input":"corp.test","url":"http://corp.test","status_code":200,"failed":false}`+"\n")
	s := h.scan(p.ID)
	for k := range h.execs(s.ID) {
		if strings.HasPrefix(k, "nuclei") {
			t.Errorf("unexpected execution %s", k)
		}
	}
	if _, err := os.Stat(filepath.Join(h.bin, "nuclei.calls")); err == nil {
		t.Error("nuclei was started in a project that does not permit vulnerability checks")
	}
}

// Template policy: the global settings decide what runs, a project may override them, disruptive
// templates stay excluded unless allowed globally, and an individually disabled template is passed
// to Nuclei as an exclusion.
func TestVulnerabilityTemplatePolicy(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.project("Policy", 3, 2, []string{"corp.test"}, nil, nil)
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.5"))
	testdb.Put(t, h.bin, "httpx.jsonl", `{"input":"corp.test","url":"http://corp.test","status_code":200,"failed":false}`+"\n")
	if _, err := h.q.UpdateTool(ctx, db.UpdateToolParams{ID: "nuclei", Enabled: true, Config: []byte(`{"severities":["critical","high"],"exclude_tags":["wordpress"],"exclude_templates":["CVE-2026-0001"],"rate_limit":30,"update_before_scan":false}`)}); err != nil {
		t.Fatal(err)
	}
	h.scan(p.ID) // first scan: no templates yet, so they are installed even though updating before scans is off
	argv, _ := os.ReadFile(filepath.Join(h.bin, "nuclei.argv"))
	for _, want := range []string{"-s critical,high ", "-etags dos,fuzz,intrusive,wordpress", "-eid ", "-rl 30"} {
		if !strings.Contains(string(argv), want) {
			t.Errorf("global policy: arguments lack %q: %s", want, argv)
		}
	}
	if strings.Contains(string(argv), "-tags ") {
		t.Errorf("no required tags were configured: %s", argv)
	}
	// second scan: templates are installed and updating before scans is off -> no update call
	testdb.Put(t, h.bin, "nuclei.calls", "")
	s2 := h.scan(p.ID)
	calls, _ := os.ReadFile(filepath.Join(h.bin, "nuclei.calls"))
	if got := strings.Join(strings.Fields(string(calls)), ","); got != "scan" {
		t.Errorf("calls = %q; with updates before scans switched off only the scan must run", got)
	}
	if d := h.execs(s2.ID)["nuclei:update templates"]; d.State != "COMPLETED" || !strings.Contains(d.Detail, "switched off") {
		t.Errorf("update step: %s %q", d.State, d.Detail)
	}
	// project policy overrides severities and tags, but cannot allow disruptive templates
	if err := h.q.SetProjectVulnPolicy(ctx, db.SetProjectVulnPolicyParams{ID: p.ID, Policy: []byte(`{"severities":["medium"],"include_tags":["cve","exposure"],"exclude_tags":[],"allow_intrusive":true}`)}); err != nil {
		t.Fatal(err)
	}
	h.scan(p.ID)
	argv, _ = os.ReadFile(filepath.Join(h.bin, "nuclei.argv"))
	for _, want := range []string{"-s medium ", "-tags cve,exposure", "-etags dos,fuzz,intrusive "} {
		if !strings.Contains(string(argv)+" ", want) {
			t.Errorf("project policy: arguments lack %q: %s", want, argv)
		}
	}
	if strings.Contains(string(argv), "wordpress") {
		t.Errorf("the project cleared the excluded tags: %s", argv)
	}
}

// A hostname that is an alias of a third party's name is not checked unless that is allowed; a
// triaged finding is recorded again but not announced again.
func TestVulnerabilityCoverageAndTriage(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.project("Cover", 3, 2, []string{"corp.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"web.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n"+`{"host":"shop.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.5")+rec("web.corp.test", "a", "203.0.113.10")+
		`{"host":"shop.corp.test","a":["198.51.100.7"],"cname":["shops.saas-provider.example"],"status_code":"NOERROR"}`+"\n")
	testdb.Put(t, h.bin, "httpx.jsonl", `{"input":"web.corp.test","url":"http://web.corp.test","status_code":200,"failed":false}`+"\n"+
		`{"input":"shop.corp.test","url":"https://shop.corp.test","status_code":200,"failed":false}`+"\n")
	testdb.Put(t, h.bin, "nuclei.jsonl", nucleiLine("web.corp.test", "http://web.corp.test", "exposed-config", "Exposed configuration file", "high")+
		nucleiLine("shop.corp.test", "https://shop.corp.test", "default-login", "Default administrator login", "high"))
	s1 := h.scan(p.ID)
	tg, _ := os.ReadFile(filepath.Join(h.bin, "nuclei.targets"))
	if got := strings.Join(strings.Fields(string(tg)), ","); got != "http://web.corp.test" {
		t.Errorf("targets = %s; the third-party alias must not be checked", got)
	}
	shop := h.profile(p.ID, "shop.corp.test")
	if shop.VulnStatus != "skipped" || !strings.Contains(shop.VulnDetail, "alias of shops.saas-provider.example") {
		t.Errorf("alias coverage: %q %q", shop.VulnStatus, shop.VulnDetail)
	}
	if d := h.execs(s1.ID)["nuclei:check for vulnerabilities"].Detail; !strings.Contains(d, "third-party hosting") {
		t.Errorf("execution detail must name the skipped alias: %q", d)
	}
	// The same template matching through another path on the same endpoint is the same finding.
	testdb.Put(t, h.bin, "nuclei.jsonl", strings.Replace(nucleiLine("web.corp.test", "http://web.corp.test", "exposed-config", "Exposed configuration file", "high"),
		`"matched-at":"http://web.corp.test"`, `"matched-at":"http://web.corp.test/other/path/config.yml"`, 1))
	h.scan(p.ID)
	if n := h.one(`SELECT count(*) FROM vulnerabilities WHERE template_id='exposed-config'`); n != 1 {
		t.Errorf("a different match path must not create a second finding (rows: %d)", n)
	}
	if n := h.one(`SELECT count(*) FROM vulnerabilities WHERE template_id='exposed-config' AND matched_at='http://web.corp.test/other/path/config.yml' AND endpoint='http://web.corp.test' AND status='open' AND misses=0`); n != 1 {
		t.Errorf("the finding must carry the latest match location as evidence")
	}
	if n := h.one(`SELECT count(*) FROM events WHERE type='VULNERABILITY_FOUND'`); n != 1 {
		t.Errorf("a moved match location must not be announced as a new finding (events: %d)", n)
	}
	testdb.Put(t, h.bin, "nuclei.jsonl", nucleiLine("web.corp.test", "http://web.corp.test", "exposed-config", "Exposed configuration file", "high")+
		nucleiLine("shop.corp.test", "https://shop.corp.test", "default-login", "Default administrator login", "high"))
	// allowed explicitly -> checked
	if _, err := h.q.UpdateTool(ctx, db.UpdateToolParams{ID: "nuclei", Enabled: true, Config: []byte(`{"check_third_party_hosted":true}`)}); err != nil {
		t.Fatal(err)
	}
	h.scan(p.ID)
	tg, _ = os.ReadFile(filepath.Join(h.bin, "nuclei.targets"))
	if got := strings.Join(strings.Fields(string(tg)), ","); got != "https://shop.corp.test,http://web.corp.test" {
		t.Errorf("targets with third-party hosts allowed = %s", got)
	}
	// triage: mark the web finding a false positive, let it resolve and come back -> no new event
	if _, err := h.pool.Exec(ctx, `UPDATE vulnerabilities SET triage='false_positive', triage_note='lab' WHERE template_id='exposed-config'`); err != nil {
		t.Fatal(err)
	}
	before := h.one(`SELECT count(*) FROM events WHERE type='VULNERABILITY_FOUND'`)
	testdb.Put(t, h.bin, "nuclei.jsonl", "")
	h.scan(p.ID)
	h.scan(p.ID) // two misses -> resolved
	if n := h.one(`SELECT count(*) FROM vulnerabilities WHERE template_id='exposed-config' AND status='resolved'`); n != 1 {
		t.Fatalf("finding should be resolved after two misses")
	}
	testdb.Put(t, h.bin, "nuclei.jsonl", nucleiLine("web.corp.test", "http://web.corp.test", "exposed-config", "Exposed configuration file", "high"))
	h.scan(p.ID)
	if n := h.one(`SELECT count(*) FROM vulnerabilities WHERE template_id='exposed-config' AND status='open' AND generation=2 AND triage='false_positive'`); n != 1 {
		t.Errorf("the finding must be open again and keep its triage")
	}
	if after := h.one(`SELECT count(*) FROM events WHERE type='VULNERABILITY_FOUND'`); after != before {
		t.Errorf("a triaged finding must not be announced again (%d -> %d events)", before, after)
	}
	if n := h.one(`SELECT count(*) FROM vulnerability_sightings vs JOIN vulnerabilities v ON v.id=vs.vulnerability_id WHERE v.template_id='exposed-config'`); n != 4 {
		t.Errorf("sightings of the finding = %d, want 4 (scans 1 to 3 and the last)", n)
	}
}

func TestCrtshFindsSubdomains(t *testing.T) {
	h := newHarness(t)
	p := h.project("Certs", 1, 1, []string{"certs.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"www.certs.test","input":"certs.test","sources":["anubis"]}`+"\n")
	testdb.Put(t, h.bin, "crtsh.json", `[{"common_name":"certs.test","name_value":"certs.test\n*.certs.test\nwww.certs.test"},
		{"common_name":"vpn.certs.test","name_value":"VPN.certs.test\nadmin@certs.test\nevil.other.test\n<b>.certs.test"}]`)
	testdb.Put(t, h.bin, "records.jsonl", rec("certs.test", "a", "192.0.2.1")+rec("www.certs.test", "a", "192.0.2.2")+rec("vpn.certs.test", "a", "192.0.2.3"))
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("state %s: %s", s.State, s.Stats)
	}
	hosts := h.assets(p.ID, "subdomain")
	if hosts["vpn.certs.test"].Verification != "verified" || hosts["www.certs.test"].Verification != "verified" {
		t.Errorf("names from crt.sh become assets and are resolved: %+v", hosts)
	}
	for name := range hosts {
		if !strings.HasSuffix(name, ".certs.test") || strings.Contains(name, "<") {
			t.Errorf("a name outside the domain or malformed was stored: %q", name)
		}
	}
	ex := h.execs(s.ID)["crtsh:certs.test"]
	// certs.test, www.certs.test, vpn.certs.test accepted; evil.other.test and <b>.certs.test rejected.
	if ex.State != "COMPLETED" || ex.Findings != 3 || ex.Rejected != 2 || ex.ToolVersion != "built-in" || !strings.Contains(ex.Detail, "2 certificate entries") {
		t.Errorf("crt.sh execution: %+v", ex)
	}
	if q, _ := os.ReadFile(filepath.Join(h.bin, "crtsh.query")); !strings.Contains(string(q), "q=%25.certs.test") || !strings.Contains(string(q), "output=json") {
		t.Errorf("query: %s", q)
	}
	if n := h.one(`SELECT count(*) FROM asset_sources s JOIN assets a ON a.id=s.asset_id WHERE a.project_id=$1 AND s.tool_id='crtsh' AND s.provider='crt.sh'`, p.ID); n != 3 {
		t.Errorf("crt.sh recorded as the source of %d assets, want 3", n)
	}
	if n := h.one(`SELECT count(*) FROM asset_sources s JOIN assets a ON a.id=s.asset_id WHERE a.value='www.certs.test' AND a.project_id=$1`, p.ID); n < 2 {
		t.Errorf("www.certs.test was found by two tools; sources recorded: %d", n)
	}

	// crt.sh is down: the scan still runs with the other tools and says what is missing.
	if _, err := h.q.UpdateTool(context.Background(), db.UpdateToolParams{Enabled: true, Config: []byte(`{"attempts": 1}`), ID: "crtsh"}); err != nil {
		t.Fatal(err)
	}
	testdb.Put(t, h.bin, "crtsh.fail", "1")
	s = h.scan(p.ID)
	ex = h.execs(s.ID)["crtsh:certs.test"]
	if s.State != "PARTIALLY_COMPLETED" || ex.State != "FAILED" || !strings.Contains(ex.Detail, "HTTP status 503") {
		t.Errorf("crt.sh unavailable: scan=%s exec=%+v", s.State, ex)
	}
	if hosts := h.assets(p.ID, "subdomain"); hosts["vpn.certs.test"].Status != "active" {
		t.Errorf("a failed source must not make its earlier findings inactive: %+v", hosts["vpn.certs.test"])
	}
	// Switched off for the project: not planned at all.
	testdb.Put(t, h.bin, "crtsh.fail", "")
	if _, err := h.pool.Exec(context.Background(), `INSERT INTO project_tools (project_id, tool_id, enabled) VALUES ($1,'crtsh',false)`, p.ID); err != nil {
		t.Fatal(err)
	}
	s = h.scan(p.ID)
	if _, planned := h.execs(s.ID)["crtsh:certs.test"]; planned || s.State != "COMPLETED" {
		t.Errorf("a tool disabled for the project must not run: planned=%v state=%s", planned, s.State)
	}
}

func TestAmassFindsSubdomains(t *testing.T) {
	h := newHarness(t)
	p := h.project("Amass", 1, 1, []string{"vulnweb.com"}, nil, nil)
	// Lines as Amass v4.2.0 printed them for this domain on 2026-12-08, plus hostile ones.
	testdb.Put(t, h.bin, "amass.txt", strings.Join([]string{
		"vulnweb.com (FQDN) --> mx_record --> alt3.aspmx.l.google.com (FQDN)",
		"vulnweb.com (FQDN) --> a_record --> 44.228.249.3 (IPAddress)",
		"vulnweb.com (FQDN) --> ns_record --> ns-136.awsdns-17.com (FQDN)",
		"alt3.aspmx.l.google.com (FQDN) --> a_record --> 142.250.147.26 (IPAddress)",
		"testphp.vulnweb.com (FQDN) --> a_record --> 44.228.249.3 (IPAddress)",
		"TestASP.vulnweb.com (FQDN) --> a_record --> 44.238.29.244 (IPAddress)",
		"testphp.vulnweb.com (FQDN) --> aaaa_record --> 2600:9000:5302:2d00::1 (IPAddress)",
		"44.224.0.0/11 (Netblock) --> contains --> 44.228.249.3 (IPAddress)",
		"16509 (ASN) --> managed_by --> AMAZON-02 - Amazon.com, Inc. (RIROrganization)",
		"16509 (ASN) --> announces --> 44.224.0.0/11 (Netblock)",
		"",
		"<script>.vulnweb.com (FQDN) --> a_record --> 192.0.2.9 (IPAddress)",
		"some banner text that is not a relationship",
	}, "\n")+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("vulnweb.com", "a", "192.0.2.1")+rec("testphp.vulnweb.com", "a", "192.0.2.2")+rec("testasp.vulnweb.com", "a", "192.0.2.3"))
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("state %s: %s", s.State, s.Stats)
	}
	hosts := h.assets(p.ID, "subdomain")
	if hosts["testphp.vulnweb.com"].Verification != "verified" || hosts["testasp.vulnweb.com"].Verification != "verified" {
		t.Errorf("hostnames from Amass become assets: %+v", hosts)
	}
	for name := range hosts {
		if !strings.HasSuffix(name, ".vulnweb.com") || strings.Contains(name, "<") {
			t.Errorf("a third-party or malformed name was stored: %q", name)
		}
	}
	ex := h.execs(s.ID)["amass:vulnweb.com"]
	// Accepted: vulnweb.com, testphp, testasp. Refused: the <script> name and the banner line.
	if ex.State != "COMPLETED" || ex.Findings != 3 || ex.Rejected != 2 || ex.ToolVersion != "4.2.0" ||
		!strings.Contains(ex.Detail, "11 relationship lines read; 2 hostnames outside the domain ignored") {
		t.Errorf("amass execution: %+v", ex)
	}
	argv, _ := os.ReadFile(filepath.Join(h.bin, "amass.argv"))
	if !strings.HasPrefix(string(argv), "enum -passive -d vulnweb.com -nocolor -timeout 10 -dir ") {
		t.Errorf("command line: %s", argv)
	}
	if n := h.one(`SELECT count(*) FROM asset_sources s JOIN assets a ON a.id=s.asset_id WHERE a.project_id=$1 AND s.tool_id='amass'`, p.ID); n != 3 {
		t.Errorf("amass recorded as the source of %d assets, want 3", n)
	}
	// Amass sends DNS queries, so a passive-only project never runs it.
	pp := h.project("AmassPassive", 0, 1, []string{"quiet2.test"}, nil, nil)
	s = h.scan(pp.ID)
	if _, planned := h.execs(s.ID)["amass:quiet2.test"]; planned {
		t.Error("amass must not run in a passive-only project")
	}
	// A crash is reported and the scan is partial.
	testdb.Put(t, h.bin, "amass.fail", "1")
	s = h.scan(p.ID)
	if ex := h.execs(s.ID)["amass:vulnweb.com"]; s.State != "PARTIALLY_COMPLETED" || ex.State != "FAILED" {
		t.Errorf("failing amass: scan=%s exec=%+v", s.State, ex)
	}
}

func TestTelegramChannelGetsOneCardPerNewSubdomain(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.project("Cards", 1, 3, []string{"cards.test"}, nil, nil)
	channel := func(kind, name, config string) uuid.UUID {
		id := uuid.Must(uuid.NewV7())
		sealed, _ := h.box.Seal([]byte("https://chat.example.com/hooks/x"), "channel:"+id.String())
		if _, err := h.q.CreateChannel(ctx, db.CreateChannelParams{ID: id, Kind: kind, Name: name, Enabled: true, Config: []byte(config),
			Secret: sealed, EventTypes: []string{}, MinSeverity: "low", VulnMinSeverity: "medium"}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	tgCards := channel("telegram", "tg", `{"chat_id":"-1"}`)
	tgPlain := channel("telegram", "tg-plain", `{"chat_id":"-2","asset_cards":false}`)
	mm := channel("mattermost", "mm", `{}`)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"www.cards.test","input":"cards.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("cards.test", "a", "192.0.2.1")+rec("www.cards.test", "a", "192.0.2.2"))
	h.scan(p.ID) // baseline: nothing is announced
	if n := h.one(`SELECT count(*) FROM notification_deliveries`); n != 0 {
		t.Fatalf("the baseline queued %d deliveries", n)
	}
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"www.cards.test","input":"cards.test","sources":["crtsh"]}`+"\n"+
		`{"host":"api.cards.test","input":"cards.test","sources":["crtsh"]}`+"\n"+`{"host":"shop.cards.test","input":"cards.test","sources":["crtsh"]}`+"\n"+
		`{"host":"later.cards.test","input":"cards.test","sources":["crtsh"]}`+"\n") // found, but does not resolve yet
	testdb.Put(t, h.bin, "records.jsonl", rec("cards.test", "a", "192.0.2.1")+rec("www.cards.test", "a", "192.0.2.99")+
		rec("api.cards.test", "a", "192.0.2.3")+rec("shop.cards.test", "a", "192.0.2.4"))
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("state %s: %s", s.State, s.Stats)
	}
	bodies := func(ch uuid.UUID, kind string) []string {
		rows, err := h.pool.Query(ctx, `SELECT body FROM notification_deliveries WHERE channel_id=$1 AND kind=$2 ORDER BY next_attempt_at, id`, ch, kind)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var b string
			rows.Scan(&b)
			out = append(out, b)
		}
		return out
	}
	cards := bodies(tgCards, "asset")
	if len(cards) != 3 {
		t.Fatalf("cards: %d, want one per new subdomain that resolves and one for the host whose address changed: %v", len(cards), cards)
	}
	all := strings.Join(cards, "\n---\n")
	if strings.Contains(all, "later.cards.test") || strings.Contains(all, "does not resolve yet") {
		t.Errorf("a name that does not resolve must not get a card:\n%s", all)
	}
	for _, want := range []string{"🆕 <b>New subdomain</b>", "<code>api.cards.test</code>", "<code>shop.cards.test</code>", "<code>192.0.2.3</code>", "<code>192.0.2.4</code>",
		"📁 Cards", "Vulnerabilities:</b> not checked in this project"} {
		if !strings.Contains(all, want) {
			t.Errorf("cards lack %q:\n%s", want, all)
		}
	}
	if n := h.one(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1 AND kind='asset' AND format='html' AND asset_id IS NOT NULL AND next_attempt_at > created_at`, tgCards); n != 3 {
		t.Errorf("cards are HTML, linked to their asset and sent after the digest: %d", n)
	}
	// The digest of that channel keeps everything else and does not repeat the new hosts.
	dg := bodies(tgCards, "scan")
	if len(dg) != 1 || strings.Contains(dg[0], "api.cards.test") || !strings.Contains(dg[0], "www.cards.test") || strings.Contains(dg[0], "later.cards.test") || !strings.Contains(dg[0], "3 host(s) follow as separate messages") || strings.Contains(dg[0], "www.cards.test now resolves") {
		t.Errorf("digest of the card channel: %v", dg)
	}
	// Channels without cards are unchanged: one digest that lists the new hosts.
	for name, ch := range map[string]uuid.UUID{"telegram with cards off": tgPlain, "mattermost": mm} {
		if c := bodies(ch, "asset"); len(c) != 0 {
			t.Errorf("%s got cards: %v", name, c)
		}
		if d := bodies(ch, "scan"); len(d) != 1 || !strings.Contains(d[0], "api.cards.test") || !strings.Contains(d[0], "shop.cards.test") || strings.Contains(d[0], "separate messages") {
			t.Errorf("%s digest: %v", name, d)
		}
	}
	// Re-processing the scan's result does not queue the cards again.
	h.scan(p.ID)
	if n := h.one(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1 AND kind='asset'`, tgCards); n != 3 {
		t.Errorf("cards after another scan without new hosts: %d", n)
	}	// When the name starts to resolve it gets its card, once.
	testdb.Put(t, h.bin, "records.jsonl", rec("cards.test", "a", "192.0.2.1")+rec("www.cards.test", "a", "192.0.2.99")+
		rec("api.cards.test", "a", "192.0.2.3")+rec("shop.cards.test", "a", "192.0.2.4")+rec("later.cards.test", "a", "192.0.2.5"))
	h.scan(p.ID)
	cards = bodies(tgCards, "asset")
	if all := strings.Join(cards, "\n"); len(cards) != 5 || !strings.Contains(all, "<code>later.cards.test</code>") || !strings.Contains(all, "www.cards.test now resolves to 192.0.2.99 (was 192.0.2.2, 192.0.2.99)") || !strings.Contains(all, "<code>192.0.2.5</code>") {
		t.Errorf("the name that now resolves should get its card, and the host whose address changed again its own message: %v", cards)
	}
	h.scan(p.ID)
	if n := h.one(`SELECT count(*) FROM notification_deliveries WHERE channel_id=$1 AND kind='asset'`, tgCards); n != 5 {
		t.Errorf("cards after one more scan: %d", n)
	}
}

func TestBruteForceWordLists(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.project("Brute", 1, 3, []string{"brute.test"}, nil, nil)
	testdb.Put(t, h.bin, "brute.jsonl", rec("zeta-internal.brute.test", "a", "192.0.2.9"))
	testdb.Put(t, h.bin, "records.jsonl", rec("brute.test", "a", "192.0.2.1")+rec("zeta-internal.brute.test", "a", "192.0.2.9"))
	// Default: the built-in list.
	s := h.scan(p.ID)
	ex := h.execs(s.ID)["dnsx-bruteforce:brute.test"]
	if ex.State != "COMPLETED" || ex.Findings != 1 || !strings.Contains(ex.Detail, fmt.Sprintf("%d words tried.", len(tools.Wordlist))) {
		t.Errorf("built-in list: %+v", ex)
	}
	// The operator's own words are added.
	if _, err := h.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: true, Config: []byte(`{"custom_words": ["zeta-internal", "corp.eu", "www"]}`), ID: "dnsx-bruteforce"}); err != nil {
		t.Fatal(err)
	}
	s = h.scan(p.ID)
	if ex := h.execs(s.ID)["dnsx-bruteforce:brute.test"]; !strings.Contains(ex.Detail, fmt.Sprintf("%d words tried.", len(tools.Wordlist)+2)) {
		t.Errorf("built-in plus own words: %q", ex.Detail)
	}
	// Only the operator's own words.
	h.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: true, Config: []byte(`{"use_builtin": false, "custom_words": ["zeta-internal", "corp.eu"]}`), ID: "dnsx-bruteforce"})
	s = h.scan(p.ID)
	if ex := h.execs(s.ID)["dnsx-bruteforce:brute.test"]; !strings.Contains(ex.Detail, "2 words tried.") {
		t.Errorf("own words only: %q", ex.Detail)
	}
	// Nothing to try: the step is skipped with a reason and the scan still completes.
	h.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: true, Config: []byte(`{"use_builtin": false}`), ID: "dnsx-bruteforce"})
	s = h.scan(p.ID)
	if ex := h.execs(s.ID)["dnsx-bruteforce:brute.test"]; s.State != "COMPLETED" || ex.State != "SKIPPED" || !strings.Contains(ex.Detail, "Nothing to try") {
		t.Errorf("no words: scan=%s exec=%+v", s.State, ex)
	}
	// A stored word that is not a label (edited in the database, or from an older version) is dropped.
	h.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: true, Config: []byte(`{"use_builtin": false, "custom_words": ["ok", "-r 1.1.1.1"]}`), ID: "dnsx-bruteforce"})
	s = h.scan(p.ID)
	if ex := h.execs(s.ID)["dnsx-bruteforce:brute.test"]; ex.State != "SKIPPED" {
		t.Errorf("an invalid stored word list must be dropped as a whole, not reach the command line: %+v", ex)
	}
}

func TestWaybackFindsSubdomains(t *testing.T) {
	h := newHarness(t)
	p := h.project("Archive", 0, 1, []string{"arch.test"}, nil, nil) // passive-only: the lookup may run
	testdb.Put(t, h.bin, "wayback.txt", strings.Join([]string{
		"http://www.arch.test:80/", "https://www.arch.test/about?x=1", "http://OLD-Shop.arch.test/cart", "https://beta.arch.test.:8443/login",
		"http://user:pw@intranet.arch.test/", "arch.test/robots.txt", "http://cdn.other-company.test/lib.js", "https://evil.test/?u=http://x.arch.test/",
		"http://<script>.arch.test/", "http://%20bad.arch.test/", "",
	}, "\n")+"\n")
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("state %s: %s", s.State, s.Stats)
	}
	var names []string
	for n := range h.assets(p.ID, "subdomain") {
		names = append(names, n)
	}
	sort.Strings(names)
	wantEq(t, "subdomains", names, []string{"beta.arch.test", "intranet.arch.test", "old-shop.arch.test", "www.arch.test"})
	ex := h.execs(s.ID)["wayback:arch.test"]
	if ex.State != "COMPLETED" || ex.Findings != 5 || ex.ToolVersion != "built-in" || !strings.Contains(ex.Detail, "11 archived URLs read, 5 hostnames under the domain") {
		t.Errorf("wayback execution: %+v", ex)
	}
	q, _ := os.ReadFile(filepath.Join(h.bin, "wayback.query"))
	for _, want := range []string{"/cdx/search/cdx?", "url=%2A.arch.test%2F%2A", "fl=original", "collapse=urlkey", "output=txt", "limit=100000"} {
		if !strings.Contains(string(q), want) {
			t.Errorf("query %q lacks %q", q, want)
		}
	}
	if n := h.one(`SELECT count(*) FROM asset_sources s JOIN assets a ON a.id=s.asset_id WHERE a.project_id=$1 AND s.tool_id='wayback' AND s.provider='web.archive.org'`, p.ID); n != 5 {
		t.Errorf("the Wayback Machine recorded as the source of %d assets, want 5", n)
	}
	// Archived URLs are not kept anywhere: only the hostnames.
	if n := h.one(`SELECT count(*) FROM observations WHERE project_id=$1 AND attributes::text LIKE '%cart%'`, p.ID); n != 0 {
		t.Errorf("an archived URL was stored in %d observations", n)
	}
	h.q.UpdateTool(context.Background(), db.UpdateToolParams{Enabled: true, Config: []byte(`{"attempts": 1}`), ID: "wayback"})
	testdb.Put(t, h.bin, "wayback.fail", "1")
	s = h.scan(p.ID)
	if ex := h.execs(s.ID)["wayback:arch.test"]; s.State != "PARTIALLY_COMPLETED" || ex.State != "FAILED" || !strings.Contains(ex.Detail, "HTTP status 503") {
		t.Errorf("service unavailable: scan=%s exec=%+v", s.State, ex)
	}
}

func TestScreenshotsOfWebPages(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.project("Shots", 2, 3, []string{"pics.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", strings.Join([]string{
		`{"host":"www.pics.test","input":"pics.test","sources":["crtsh"]}`, `{"host":"broken.pics.test","input":"pics.test","sources":["crtsh"]}`,
		`{"host":"mail.pics.test","input":"pics.test","sources":["crtsh"]}`, `{"host":"intra.pics.test","input":"pics.test","sources":["crtsh"]}`,
	}, "\n")+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("pics.test", "a", "203.0.113.1")+rec("www.pics.test", "a", "203.0.113.2")+rec("broken.pics.test", "a", "203.0.113.3")+
		rec("mail.pics.test", "a", "203.0.113.4")+rec("intra.pics.test", "a", "10.1.2.3"))
	testdb.Put(t, h.bin, "httpx.jsonl", strings.Join([]string{
		`{"input":"pics.test","url":"https://pics.test","status_code":200,"title":"Pics","failed":false}`,
		`{"input":"www.pics.test","url":"https://www.pics.test","status_code":200,"title":"Pics","failed":false}`,
		`{"input":"broken.pics.test","url":"http://broken.pics.test","status_code":500,"title":"","failed":false}`,
		`{"input":"mail.pics.test","failed":true}`,
	}, "\n")+"\n")
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("state %s: %s", s.State, s.Stats)
	}
	ex := h.execs(s.ID)["screenshot:take screenshots"]
	if ex.State != "COMPLETED" || ex.Findings != 2 || ex.Rejected != 1 || ex.ToolVersion != "158.0.8127.107" ||
		!strings.Contains(ex.Detail, "2 pictures taken, 1 pages could not be photographed (first: broken.pics.test: the page did not finish loading in time)") {
		t.Errorf("screenshot execution: %+v", ex)
	}
	urls, _ := os.ReadFile(filepath.Join(h.bin, "shots.urls"))
	got := strings.Fields(string(urls))
	sort.Strings(got)
	// Only pages that answered: not the host without a web server, and never the internal address.
	wantEq(t, "photographed URLs", got, []string{"http://broken.pics.test", "https://pics.test", "https://www.pics.test"})
	if n := h.one(`SELECT count(*) FROM host_screenshots WHERE project_id=$1 AND image IS NOT NULL AND bytes > 0 AND taken_at IS NOT NULL AND error = ''`, p.ID); n != 2 {
		t.Errorf("stored pictures: %d, want 2", n)
	}
	if n := h.one(`SELECT count(*) FROM host_screenshots s JOIN assets a ON a.id=s.asset_id WHERE a.value='broken.pics.test' AND s.image IS NULL AND s.error LIKE '%did not finish%'`); n != 1 {
		t.Errorf("the failed page records why: %d", n)
	}
	// The next scan leaves fresh pictures alone and does not retry the page that just failed.
	os.Remove(filepath.Join(h.bin, "shots.urls"))
	s = h.scan(p.ID)
	if ex := h.execs(s.ID)["screenshot:take screenshots"]; ex.State != "COMPLETED" || ex.Findings != 0 || !strings.Contains(ex.Detail, "all 3 pictures are still fresh") {
		t.Errorf("second scan: %+v", ex)
	}
	if _, err := os.Stat(filepath.Join(h.bin, "shots.urls")); err == nil {
		t.Error("a fresh picture was taken again")
	}
	// With refresh set to 0 every scan takes new pictures; a per-scan limit holds the rest back.
	h.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: true, Config: []byte(`{"refresh_days": 0, "max_hosts": 2}`), ID: "screenshot"})
	s = h.scan(p.ID)
	if ex := h.execs(s.ID)["screenshot:take screenshots"]; ex.Findings+ex.Rejected != 2 || !strings.Contains(ex.Detail, "1 left for the next scan") {
		t.Errorf("limit per scan: %+v", ex)
	}
	// A project that only permits DNS never photographs anything.
	p1 := h.project("NoShots", 1, 3, []string{"dnsonly.test"}, nil, nil)
	s = h.scan(p1.ID)
	if _, planned := h.execs(s.ID)["screenshot:take screenshots"]; planned {
		t.Error("screenshots were planned in a project without active probing")
	}
}

func TestOwnNameServersAreAskedFirst(t *testing.T) {
	h := newHarness(t)
	port := testdb.FakeNameServer(t, "own.test")
	h.runner.Cfg.AllowInternalProbe = true // the stand-in name server is on a loopback address
	h.runner.Cfg.NameServerPort = port
	p := h.project("Own", 1, 3, []string{"own.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", strings.Join([]string{
		`{"host":"www.own.test","input":"own.test","sources":["crtsh"]}`,
		`{"host":"shop.own.test","input":"own.test","sources":["crtsh"]}`,
		`{"host":"legacy.own.test","input":"own.test","sources":["crtsh"]}`,
	}, "\n")+"\n")
	// What a recursive resolver says. ns2 is listed for the zone but nothing answers there.
	testdb.Put(t, h.bin, "records.jsonl", rec("own.test", "a", "192.0.2.1", "ns", "ns1.own.test,ns2.own.test")+
		rec("ns1.own.test", "a", "127.0.0.1")+rec("ns2.own.test", "a", "127.0.0.2")+
		rec("shop.own.test", "cname", "shops.provider.example", "a", "198.51.100.7")+rec("legacy.own.test", "a", "192.0.2.30"))
	// What the domain's own name server says: nothing about the alias target outside its zone, and
	// nothing at all about legacy (think of a part of the zone that is delegated elsewhere).
	testdb.Put(t, h.bin, "records.auth.jsonl", rec("own.test", "a", "192.0.2.1")+rec("www.own.test", "a", "192.0.2.10")+
		rec("shop.own.test", "cname", "shops.provider.example"))
	testdb.Put(t, h.bin, "brute.jsonl", rec("www.own.test", "a", "192.0.2.10"))
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("state %s: %s\n%s", s.State, s.Stats, h.logs)
	}
	ex := h.execs(s.ID)
	ns := ex["dnsx:find the domains' own name servers"]
	if ns.State != "COMPLETED" || ns.Findings != 1 || !strings.Contains(ns.Detail, "own.test: 1 (ns1.own.test, ns2.own.test)") {
		t.Errorf("name server step: %+v", ns)
	}
	own := fmt.Sprintf("-r 127.0.0.1:%d ", port)
	argv, _ := os.ReadFile(filepath.Join(h.bin, "dnsx.argv"))
	var atOwn, brute, withBroken int
	for _, line := range strings.Split(string(argv), "\n") {
		if strings.Contains(line+" ", own) {
			atOwn++
			if strings.Contains(line, " -w ") {
				brute++
			}
		}
		if strings.Contains(line, "127.0.0.2") {
			withBroken++
		}
	}
	if atOwn < 3 || brute != 1 || withBroken != 0 {
		t.Errorf("queries at the domain's own name server: %d (brute force %d), at the broken one: %d\n%s", atOwn, brute, withBroken, argv)
	}
	hosts := h.assets(p.ID, "subdomain")
	for _, name := range []string{"www.own.test", "shop.own.test", "legacy.own.test"} {
		if hosts[name].Verification != "verified" {
			t.Errorf("%s: %+v", name, hosts[name])
		}
	}
	// www: answered first-hand. shop: the alias first-hand, its address from the resolver. legacy: the resolver alone.
	for name, want := range map[string]string{"www.own.test": "192.0.2.10", "shop.own.test": "198.51.100.7", "legacy.own.test": "192.0.2.30"} {
		if got := strings.Join(h.profile(p.ID, name).Ips, ","); got != want {
			t.Errorf("%s resolves to %q, want %q", name, got, want)
		}
	}
	if n := h.one(`SELECT count(*) FROM assets WHERE project_id=$1 AND type='dns_record' AND value='shop.own.test CNAME shops.provider.example'`, p.ID); n != 1 {
		t.Errorf("the alias the name server returned is not stored (%d)", n)
	}
	if rr := ex["dnsx:resolve hostnames"]; rr.State != "COMPLETED" || !strings.Contains(rr.Detail, "answered by their domain's own name servers") {
		t.Errorf("resolution step: %+v", rr)
	}

	// Switched off: every query goes to the configured resolvers again.
	if _, err := h.q.UpdateTool(context.Background(), db.UpdateToolParams{Enabled: true, Config: []byte(`{"authoritative": false}`), ID: "dnsx"}); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(h.bin, "dnsx.argv"))
	s = h.scan(p.ID)
	argv, _ = os.ReadFile(filepath.Join(h.bin, "dnsx.argv"))
	if _, planned := h.execs(s.ID)["dnsx:find the domains' own name servers"]; planned || strings.Contains(string(argv), " -r ") {
		t.Errorf("with the option off no name server is looked up or asked: planned=%v\n%s", planned, argv)
	}
}

func TestWildcardAliasIsRecognisedAtTheOwnNameServer(t *testing.T) {
	h := newHarness(t)
	port := testdb.FakeNameServer(t, "walias.test")
	h.runner.Cfg.AllowInternalProbe = true
	h.runner.Cfg.NameServerPort = port
	p := h.project("WAlias", 1, 3, []string{"walias.test"}, nil, nil)
	testdb.Put(t, h.bin, "records.jsonl", rec("walias.test", "a", "192.0.2.1", "ns", "ns1.walias.test")+rec("ns1.walias.test", "a", "127.0.0.1")+
		rec("real.walias.test", "a", "192.0.2.201"))
	testdb.Put(t, h.bin, "records.auth.jsonl", rec("walias.test", "a", "192.0.2.1")+rec("real.walias.test", "a", "192.0.2.201"))
	// The zone answers every name with an alias to a provider. The name server returns only the alias;
	// a resolver also returns the provider's address.
	testdb.Put(t, h.bin, "wildcard.auth.jsonl", `{"host":"HOST","cname":["lb.provider.example"],"status_code":"NOERROR"}`+"\n")
	testdb.Put(t, h.bin, "wildcard.jsonl", `{"host":"HOST","cname":["lb.provider.example"],"a":["192.0.2.200"],"status_code":"NOERROR"}`+"\n")
	testdb.Put(t, h.bin, "brute.jsonl", rec("www.walias.test", "cname", "lb.provider.example")+rec("api.walias.test", "cname", "lb.provider.example")+rec("real.walias.test", "a", "192.0.2.201"))
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("state %s: %s\n%s", s.State, s.Stats, h.logs)
	}
	hosts := h.assets(p.ID, "subdomain")
	if _, ok := hosts["www.walias.test"]; ok {
		t.Error("a guessed name that only matches the wildcard alias must not become an asset")
	}
	if hosts["real.walias.test"].Verification != "verified" {
		t.Errorf("a name with its own address is real: %+v", hosts["real.walias.test"])
	}
	if ex := h.execs(s.ID)["dnsx-bruteforce:walias.test"]; ex.Findings != 1 || ex.Rejected != 2 {
		t.Errorf("brute force: %+v", ex)
	}
}

func TestVirtualHostScan(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.runner.Cfg.AllowInternalProbe = true // the stand-in web server is on a loopback address
	var mu sync.Mutex
	asked := map[string]int{}
	intranetUp := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		mu.Lock()
		asked[host]++
		up := intranetUp
		mu.Unlock()
		switch {
		case host == "intranet.vh.test" && up:
			fmt.Fprint(w, "<html><title>Staff Intranet</title>"+strings.Repeat("staff ", 100)+"</html>")
		case host == "shop.vh.test":
			fmt.Fprint(w, "<html><title>Shop origin</title>"+strings.Repeat("shop ", 200)+"</html>")
		case host == "admin.vh.test":
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, "<html><title>Admin</title></html>")
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprintf(w, "<html><title>Not found</title>no site for %s</html>", host)
		}
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())

	for id, cfg := range map[string]string{
		"vhost":           `{"rate_limit": 500, "timeout_seconds": 5}`,
		"dnsx-bruteforce": `{"use_builtin": false, "custom_words": ["admin", "dev"]}`,
	} {
		if _, err := h.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: true, Config: []byte(cfg), ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	p := h.project("VH", 2, 3, []string{"vh.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", strings.Join([]string{
		`{"host":"web.vh.test","input":"vh.test","sources":["crtsh"]}`,
		`{"host":"intranet.vh.test","input":"vh.test","sources":["crtsh"]}`,
		`{"host":"shop.vh.test","input":"vh.test","sources":["crtsh"]}`,
	}, "\n")+"\n")
	// web is the project's own server. shop is behind a CDN. intranet does not resolve.
	testdb.Put(t, h.bin, "records.jsonl", rec("vh.test", "a", "203.0.113.5")+rec("web.vh.test", "a", "127.0.0.1")+
		`{"host":"shop.vh.test","a":["104.16.0.1"],"cdn":true,"cdn-name":"cloudflare","status_code":"NOERROR"}`+"\n")
	testdb.Put(t, h.bin, "naabu.jsonl", `{"ip":"127.0.0.1","port":`+portStr+`,"protocol":"tcp"}`+"\n")
	testdb.Put(t, h.bin, "httpx.jsonl", strings.Join([]string{
		`{"input":"web.vh.test:` + portStr + `","url":"http://web.vh.test:` + portStr + `","status_code":200,"title":"Web","failed":false}`,
		`{"input":"shop.vh.test","url":"https://shop.vh.test","status_code":200,"title":"Shop","cdn":true,"cdn_name":"cloudflare","failed":false}`,
	}, "\n")+"\n")

	s1 := h.scan(p.ID)
	if s1.State != "COMPLETED" {
		t.Fatalf("scan 1: %s %s %s\n%s", s1.State, s1.Error, s1.Stats, h.logs)
	}
	ex := h.execs(s1.ID)["vhost:look for virtual hosts"]
	if ex.State != "COMPLETED" || ex.Findings != 3 || !strings.Contains(ex.Detail, "1 address(es) checked") || !strings.Contains(ex.Detail, "2 hidden site(s), 1 name(s) served directly") {
		t.Fatalf("vhost step: %+v\n%s", ex, h.logs)
	}
	stored := func() []string {
		rows, err := h.pool.Query(ctx, `SELECT a.value, v.kind, v.ip, v.port, v.scheme, v.status, v.title FROM host_vhosts v JOIN assets a ON a.id = v.asset_id WHERE v.project_id=$1 ORDER BY a.value`, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var host, kind, ip, scheme, title string
			var port, status int
			if err := rows.Scan(&host, &kind, &ip, &port, &scheme, &status, &title); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("%s %s %s://%s:%d %d %s", host, kind, scheme, ip, port, status, title))
		}
		return out
	}
	at := "http://127.0.0.1:" + portStr
	wantEq(t, "virtual hosts after scan 1", stored(), []string{
		"admin.vh.test hidden " + at + " 401 Admin",
		"intranet.vh.test hidden " + at + " 200 Staff Intranet",
		"shop.vh.test origin " + at + " 200 Shop origin",
	})
	// The guessed name became an asset, attributed to this tool, and is not treated as resolving.
	admin := h.assets(p.ID, "subdomain")["admin.vh.test"]
	if admin.Verification != "unverified" || admin.ScopeStatus != "in_scope" {
		t.Errorf("admin.vh.test: %+v", admin)
	}
	if n := h.one(`SELECT count(*) FROM asset_sources WHERE asset_id=$1 AND tool_id='vhost'`, admin.ID); n != 1 {
		t.Errorf("admin.vh.test sources from the virtual host scan: %d", n)
	}
	// Reported even in a project's first scan, once per name and address.
	var found []string
	for _, e := range h.events(p.ID, &s1.ID, true) {
		if strings.HasPrefix(e, "VHOST_FOUND") {
			found = append(found, e)
		}
	}
	wantEq(t, "events", found, []string{"VHOST_FOUND admin.vh.test", "VHOST_FOUND intranet.vh.test", "VHOST_FOUND shop.vh.test"})
	mu.Lock()
	if asked["web.vh.test"] != 0 {
		t.Errorf("web.vh.test already resolves to this address and must not be tried (%d requests)", asked["web.vh.test"])
	}
	if asked["dev.vh.test"] == 0 || asked["vh.test"] == 0 {
		t.Errorf("every other known name and every word must be tried: %v", asked)
	}
	for host := range asked {
		if host != "vh.test" && !strings.HasSuffix(host, ".vh.test") {
			t.Errorf("a name outside the project's scope was sent: %q", host)
		}
	}
	intranetUp = false
	mu.Unlock()

	// Second scan: the intranet site is gone from the server, the others are still there.
	s2 := h.scan(p.ID)
	if s2.State != "COMPLETED" {
		t.Fatalf("scan 2: %s %s", s2.State, s2.Stats)
	}
	wantEq(t, "virtual hosts after scan 2", stored(), []string{
		"admin.vh.test hidden " + at + " 401 Admin",
		"shop.vh.test origin " + at + " 200 Shop origin",
	})
	for _, e := range h.events(p.ID, &s2.ID, false) {
		if strings.HasPrefix(e, "VHOST_FOUND") {
			t.Errorf("a virtual host that was already reported is reported again: %s", e)
		}
	}
	// A project that does not permit probing never runs the step.
	passive := h.project("VHPassive", 1, 3, []string{"vhp.test"}, nil, nil)
	testdb.Put(t, h.bin, "records.jsonl", rec("vhp.test", "a", "127.0.0.1"))
	s3 := h.scan(passive.ID)
	if _, planned := h.execs(s3.ID)["vhost:look for virtual hosts"]; planned {
		t.Error("the virtual host scan must not run in a project limited to DNS")
	}
}

func TestHTTPProbeReportsThePageARedirectLeadsTo(t *testing.T) {
	h := newHarness(t)
	p := h.project("Redir", 2, 3, []string{"redir.test"}, nil, map[string]bool{"naabu": false, "screenshot": false})
	testdb.Put(t, h.bin, "records.jsonl", rec("redir.test", "a", "203.0.113.5")+rec("app.redir.test", "a", "203.0.113.6"))
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"app.redir.test","input":"redir.test","sources":["crtsh"]}`+"\n")
	// What an earlier version stored: the redirect itself.
	testdb.Put(t, h.bin, "httpx.jsonl", `{"input":"app.redir.test","url":"https://app.redir.test","status_code":302,"location":"/login","failed":false}`+"\n")
	s1 := h.scan(p.ID)
	if s1.State != "COMPLETED" {
		t.Fatalf("scan 1: %s %s", s1.State, s1.Stats)
	}
	// The command follows redirects and refuses internal addresses.
	argv, _ := os.ReadFile(filepath.Join(h.bin, "httpx.argv"))
	if a := string(argv); !strings.Contains(a, "-fr -maxr 5 -deny ") || !strings.Contains(a, "169.254.0.0/16") {
		t.Errorf("httpx argv: %s", a)
	}
	// Now the probe reports where the redirect leads.
	testdb.Put(t, h.bin, "httpx.jsonl", `{"input":"app.redir.test","url":"https://app.redir.test","final_url":"https://app.redir.test/login","status_code":200,"title":"Sign in","chain_status_codes":[302,200],"failed":false}`+"\n")
	s2 := h.scan(p.ID)
	prof := h.profile(p.ID, "app.redir.test")
	if prof.HttpStatus == nil || *prof.HttpStatus != 200 || prof.HttpTitle != "Sign in" || prof.HttpUrl != "https://app.redir.test" {
		t.Errorf("profile after following: status=%v title=%q url=%q", prof.HttpStatus, prof.HttpTitle, prof.HttpUrl)
	}
	if !strings.Contains(strings.ReplaceAll(string(prof.HttpEndpoints), " ", ""), `"final_url":"https://app.redir.test/login"`) {
		t.Errorf("where the redirect ended is not stored: %s", prof.HttpEndpoints)
	}
	// 302 -> 200 here is the probe looking further, not the host changing: no event, so no alert.
	for _, e := range h.events(p.ID, &s2.ID, false) {
		if strings.HasPrefix(e, "HTTP_STATUS_CHANGED") {
			t.Errorf("following a redirect for the first time was reported as a change: %s", e)
		}
	}
	// A real change afterwards is still reported.
	testdb.Put(t, h.bin, "httpx.jsonl", `{"input":"app.redir.test","url":"https://app.redir.test","final_url":"https://app.redir.test/login","status_code":503,"title":"Unavailable","failed":false}`+"\n")
	s3 := h.scan(p.ID)
	found := false
	for _, e := range h.events(p.ID, &s3.ID, false) {
		found = found || e == "HTTP_STATUS_CHANGED app.redir.test"
	}
	if !found {
		t.Errorf("a status change after the redirect was followed must be reported: %v", h.events(p.ID, &s3.ID, false))
	}
}

// addressProject creates a project whose targets are addresses and ranges (no domain).
func (h *harness) addressProject(name string, intrusive int32, targets map[string]string, toolsOn map[string]bool) db.Project {
	h.t.Helper()
	ctx := context.Background()
	p, err := h.q.CreateProject(ctx, db.CreateProjectParams{ID: uuid.Must(uuid.NewV7()), Name: name, Slug: strings.ToLower(name), Tags: []string{},
		Timezone: "UTC", MaxIntrusiveness: intrusive, InactiveAfterMisses: 3})
	if err != nil {
		h.t.Fatal(err)
	}
	for value, typ := range targets {
		if err := h.q.InsertTarget(ctx, db.InsertTargetParams{ID: uuid.Must(uuid.NewV7()), ProjectID: p.ID, Type: typ, Value: value}); err != nil {
			h.t.Fatal(err)
		}
	}
	for id, on := range toolsOn {
		if err := h.q.InsertProjectTool(ctx, db.InsertProjectToolParams{ProjectID: p.ID, ToolID: id, Enabled: on}); err != nil {
			h.t.Fatal(err)
		}
	}
	return p
}

func TestProjectOfAddressesIsScannedWithoutDNS(t *testing.T) {
	h := newHarness(t)
	// One single address and one small range, the way a user enters "203.0.113.50" and "198.51.100.0/29".
	p := h.addressProject("Addrs", 2, map[string]string{"203.0.113.50": "ip_address", "198.51.100.0/29": "cidr"},
		map[string]bool{"subfinder": false, "crtsh": false, "wayback": false, "amass": false, "dnsx": false, "dnsx-bruteforce": false, "vhost": false, "nuclei": false, "screenshot": false})
	os.Remove(filepath.Join(h.bin, "dnsx.argv"))
	testdb.Put(t, h.bin, "naabu.jsonl", strings.Join([]string{
		`{"ip":"203.0.113.50","port":8080,"protocol":"tcp"}`,
		`{"ip":"198.51.100.2","port":22,"protocol":"tcp"}`,
		`{"ip":"198.51.100.2","port":443,"protocol":"tcp"}`,
		`{"ip":"192.0.2.99","port":80,"protocol":"tcp"}`, // never asked about
	}, "\n")+"\n")
	testdb.Put(t, h.bin, "httpx.jsonl", strings.Join([]string{
		`{"input":"203.0.113.50:8080","url":"http://203.0.113.50:8080","status_code":200,"title":"Test page","webserver":"nginx","failed":false}`,
		`{"input":"198.51.100.2","url":"https://198.51.100.2","status_code":403,"title":"Forbidden","failed":false}`,
	}, "\n")+"\n")
	// What reverse DNS says about the two addresses that will turn out to be hosts.
	testdb.Put(t, h.bin, "records.jsonl", `{"host":"203.0.113.50","ptr":["srv1.hoster.example."],"status_code":"NOERROR"}`+"\n"+
		`{"host":"198.51.100.2","ptr":["mail.corp.example","Second.Corp.Example"],"status_code":"NOERROR"}`+"\n"+
		`{"host":"198.51.100.3","ptr":["never-a-host.example"],"status_code":"NOERROR"}`+"\n")
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s %s\n%s", s.State, s.Error, s.Stats, h.logs)
	}
	// No subdomain or resolution step runs: the port scan, the reverse lookup and the HTTP probe.
	ex := h.execs(s.ID)
	if len(ex) != 3 || ex["naabu:scan open ports"].State != "COMPLETED" || ex["httpx:probe HTTP"].State != "COMPLETED" {
		t.Fatalf("executions: %+v", ex)
	}
	// The only DNS query is the reverse lookup, and only of the addresses that are hosts.
	argv, _ := os.ReadFile(filepath.Join(h.bin, "dnsx.argv"))
	if lines := strings.Split(strings.TrimSpace(string(argv)), "\n"); len(lines) != 1 || !strings.HasSuffix(lines[0], " -ptr") {
		t.Errorf("DNS queries of a project of addresses: %q", argv)
	}
	ptr := ex["dnsx-ptr:reverse lookup of addresses"]
	if ptr.State != "COMPLETED" || ptr.Findings != 2 || !strings.Contains(ptr.Detail, "2 address(es) asked; 2 of them have a name (3 name(s) in all)") {
		t.Errorf("reverse lookup: %+v", ptr)
	}
	// The names are recorded with their address, out of scope (the project's scope is the addresses).
	names := h.assets(p.ID, "subdomain")
	for _, n := range []string{"srv1.hoster.example", "mail.corp.example", "second.corp.example"} {
		if a, ok := names[n]; !ok || a.ScopeStatus != "out_of_scope" {
			t.Errorf("name %s: %+v (present %v)", n, a, ok)
		}
	}
	if _, ok := names["never-a-host.example"]; ok {
		t.Error("an address that is not a host must not be looked up")
	}
	if n := h.one(`SELECT count(*) FROM asset_relationships r JOIN assets f ON f.id=r.from_asset_id JOIN assets t ON t.id=r.to_asset_id
		WHERE r.type='ptr_to' AND f.value='198.51.100.2' AND t.value IN ('mail.corp.example','second.corp.example')`); n != 2 {
		t.Errorf("address-to-name relations: %d", n)
	}
	if n := h.one(`SELECT count(*) FROM assets WHERE project_id=$1 AND value='203.0.113.50' AND attributes->'ptr' = '["srv1.hoster.example"]'::jsonb`, p.ID); n != 1 {
		t.Errorf("the name is not recorded on the address (%d)", n)
	}
	// A name outside the scope is never probed.
	ht0, _ := os.ReadFile(filepath.Join(h.bin, "httpx.targets"))
	if strings.Contains(string(ht0), "example") {
		t.Errorf("a reverse-DNS name was probed:\n%s", ht0)
	}
	// The single address and the six hosts of the /29 are scanned: not its network or broadcast address.
	nt, _ := os.ReadFile(filepath.Join(h.bin, "naabu.targets"))
	if got := strings.Join(strings.Fields(string(nt)), ","); got != "203.0.113.50,198.51.100.1,198.51.100.2,198.51.100.3,198.51.100.4,198.51.100.5,198.51.100.6" {
		t.Errorf("port-scan targets = %s", got)
	}
	ips := h.assets(p.ID, "ip_address")
	// The single address is a host with its open port and the web page found on it.
	single := ips["203.0.113.50"]
	if single.Verification != "verified" || single.ScopeStatus != "in_scope" {
		t.Fatalf("single address: %+v", single)
	}
	sp := h.profile(p.ID, "203.0.113.50")
	if fmt.Sprint(sp.Ports) != "[8080]" || sp.HttpUp == nil || !*sp.HttpUp || *sp.HttpStatus != 200 || sp.HttpUrl != "http://203.0.113.50:8080" || sp.HttpTitle != "Test page" || strings.Join(sp.Ips, ",") != "203.0.113.50" {
		t.Errorf("single address profile: ports=%v up=%v status=%v url=%q title=%q ips=%v", sp.Ports, sp.HttpUp, sp.HttpStatus, sp.HttpUrl, sp.HttpTitle, sp.Ips)
	}
	// In the range only the address that answered became a host.
	if len(ips) != 2 || ips["198.51.100.2"].Verification != "verified" {
		t.Fatalf("address assets: %v", ips)
	}
	rp := h.profile(p.ID, "198.51.100.2")
	if fmt.Sprint(rp.Ports) != "[22 443]" || rp.HttpUp == nil || !*rp.HttpUp || *rp.HttpStatus != 403 {
		t.Errorf("range host profile: ports=%v up=%v status=%v", rp.Ports, rp.HttpUp, rp.HttpStatus)
	}
	// The HTTP probe was given the addresses, with the open ports the scan found.
	ht, _ := os.ReadFile(filepath.Join(h.bin, "httpx.targets"))
	for _, want := range []string{"203.0.113.50", "203.0.113.50:8080", "198.51.100.2"} {
		if !strings.Contains("\n"+string(ht), "\n"+want+"\n") {
			t.Errorf("httpx targets lack %s:\n%s", want, ht)
		}
	}

	// Second scan: a new address in the range answers, and a new port opens on the single address.
	testdb.Put(t, h.bin, "naabu.jsonl", strings.Join([]string{
		`{"ip":"203.0.113.50","port":8080,"protocol":"tcp"}`,
		`{"ip":"203.0.113.50","port":22,"protocol":"tcp"}`,
		`{"ip":"198.51.100.2","port":22,"protocol":"tcp"}`,
		`{"ip":"198.51.100.2","port":443,"protocol":"tcp"}`,
		`{"ip":"198.51.100.5","port":3306,"protocol":"tcp"}`,
	}, "\n")+"\n")
	s2 := h.scan(p.ID)
	if s2.State != "COMPLETED" {
		t.Fatalf("scan 2: %s %s", s2.State, s2.Stats)
	}
	got := strings.Join(h.events(p.ID, &s2.ID, true), "; ")
	for _, want := range []string{"ASSET_DISCOVERED 198.51.100.5", "PORT_OPENED 203.0.113.50"} {
		if !strings.Contains(got, want) {
			t.Errorf("events of scan 2 lack %q: %s", want, got)
		}
	}
	if strings.Contains(got, "ASSET_DISCOVERED 198.51.100.2") {
		t.Errorf("a host that was already known was announced again: %s", got)
	}

	// Addresses can only be scanned by connecting to them: a project limited to DNS says so plainly.
	q := h.addressProject("AddrsPassive", 1, map[string]string{"203.0.113.60": "ip_address"}, nil)
	if f := h.scan(q.ID); f.State != "FAILED" || !strings.Contains(f.Error, "only IP address targets") || !strings.Contains(f.Error, "naabu") {
		t.Errorf("DNS-only project of addresses: %s %q", f.State, f.Error)
	}
}

func TestAddressesAlongsideADomain(t *testing.T) {
	h := newHarness(t)
	p := h.project("Mixed", 2, 3, []string{"mixed.test"}, nil, map[string]bool{"screenshot": false})
	if err := h.q.InsertTarget(context.Background(), db.InsertTargetParams{ID: uuid.Must(uuid.NewV7()), ProjectID: p.ID, Type: "ip_address", Value: "203.0.113.77"}); err != nil {
		t.Fatal(err)
	}
	testdb.Put(t, h.bin, "records.jsonl", rec("mixed.test", "a", "203.0.113.5"))
	testdb.Put(t, h.bin, "naabu.jsonl", `{"ip":"203.0.113.5","port":443,"protocol":"tcp"}`+"\n"+`{"ip":"203.0.113.77","port":8443,"protocol":"tcp"}`+"\n")
	testdb.Put(t, h.bin, "httpx.jsonl", `{"input":"mixed.test","url":"https://mixed.test","status_code":200,"failed":false}`+"\n")
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s", s.State, s.Stats)
	}
	// The domain is handled as before, and the address is scanned next to it.
	if ex := h.execs(s.ID); ex["dnsx:resolve hostnames"].State != "COMPLETED" || ex["naabu:scan open ports"].State != "COMPLETED" {
		t.Fatalf("executions: %+v", ex)
	}
	nt, _ := os.ReadFile(filepath.Join(h.bin, "naabu.targets"))
	if got := strings.Join(strings.Fields(string(nt)), ","); got != "203.0.113.77,203.0.113.5" && got != "203.0.113.5,203.0.113.77" {
		t.Errorf("port-scan targets = %s", got)
	}
	if ap := h.profile(p.ID, "203.0.113.77"); fmt.Sprint(ap.Ports) != "[8443]" {
		t.Errorf("address target ports: %v", ap.Ports)
	}
	// The address the domain resolves to is not a target itself: it stays out of scope and unprobed.
	if a := h.assets(p.ID, "ip_address")["203.0.113.5"]; a.ScopeStatus != "out_of_scope" {
		t.Errorf("resolved address: %+v", a)
	}
}

func TestPlainHTTPOnPort443IsFound(t *testing.T) {
	h := newHarness(t)
	p := h.addressProject("Plain443", 2, map[string]string{"203.0.113.80": "ip_address", "203.0.113.81": "ip_address"},
		map[string]bool{"screenshot": false, "nuclei": false, "dnsx-ptr": false})
	testdb.Put(t, h.bin, "naabu.jsonl", `{"ip":"203.0.113.80","port":22,"protocol":"tcp"}`+"\n"+`{"ip":"203.0.113.80","port":443,"protocol":"tcp"}`+"\n"+
		`{"ip":"203.0.113.81","port":443,"protocol":"tcp"}`+"\n")
	testdb.Put(t, h.bin, "httpx.jsonl", strings.Join([]string{
		// .80 serves plain HTTP on 443 (like "python3 -m http.server 443"): HTTPS fails, plain HTTP answers.
		`{"input":"http://203.0.113.80:443","url":"http://203.0.113.80:443","status_code":200,"title":"Directory listing for /","failed":false}`,
		// .81 is an ordinary HTTPS server: it answers HTTPS, and plain HTTP on 443 with an error page.
		`{"input":"203.0.113.81","url":"https://203.0.113.81","status_code":200,"title":"Shop","failed":false}`,
		`{"input":"http://203.0.113.81:443","url":"http://203.0.113.81:443","status_code":400,"title":"400 The plain HTTP request was sent to HTTPS port","failed":false}`,
	}, "\n")+"\n")
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s %s", s.State, s.Error, s.Stats)
	}
	ht, _ := os.ReadFile(filepath.Join(h.bin, "httpx.targets"))
	for _, want := range []string{"203.0.113.80", "http://203.0.113.80:443", "http://203.0.113.81:443"} {
		if !strings.Contains("\n"+string(ht), "\n"+want+"\n") {
			t.Errorf("httpx targets lack %s:\n%s", want, ht)
		}
	}
	plain := h.profile(p.ID, "203.0.113.80")
	if plain.HttpUp == nil || !*plain.HttpUp || *plain.HttpStatus != 200 || plain.HttpUrl != "http://203.0.113.80:443" || plain.HttpTitle != "Directory listing for /" {
		t.Errorf("plain HTTP on 443: up=%v status=%v url=%q title=%q", plain.HttpUp, plain.HttpStatus, plain.HttpUrl, plain.HttpTitle)
	}
	tls := h.profile(p.ID, "203.0.113.81")
	if tls.HttpUrl != "https://203.0.113.81" || *tls.HttpStatus != 200 || strings.Contains(string(tls.HttpEndpoints), "plain HTTP request") {
		t.Errorf("an HTTPS server must not also be listed with the error page for plain HTTP: url=%q status=%v endpoints=%s", tls.HttpUrl, tls.HttpStatus, tls.HttpEndpoints)
	}
}

func TestOpenedPortAlertSaysWhatAnswersThere(t *testing.T) {
	h := newHarness(t)
	p := h.addressProject("PortWhat", 2, map[string]string{"203.0.113.90": "ip_address"}, map[string]bool{"screenshot": false, "nuclei": false, "dnsx-ptr": false})
	testdb.Put(t, h.bin, "naabu.jsonl", `{"ip":"203.0.113.90","port":22,"protocol":"tcp"}`+"\n")
	testdb.Put(t, h.bin, "httpx.jsonl", "\n")
	h.scan(p.ID) // the first look: nothing is "newly" open
	// Then three ports open: plain HTTP on 443, HTTPS on 8443, and 9000 where no web server answers; and Redis.
	testdb.Put(t, h.bin, "naabu.jsonl", strings.Join([]string{
		`{"ip":"203.0.113.90","port":22,"protocol":"tcp"}`, `{"ip":"203.0.113.90","port":443,"protocol":"tcp"}`,
		`{"ip":"203.0.113.90","port":8443,"protocol":"tcp"}`, `{"ip":"203.0.113.90","port":9000,"protocol":"tcp"}`, `{"ip":"203.0.113.90","port":6379,"protocol":"tcp"}`,
	}, "\n")+"\n")
	testdb.Put(t, h.bin, "httpx.jsonl", strings.Join([]string{
		`{"input":"http://203.0.113.90:443","url":"http://203.0.113.90:443","status_code":200,"title":"Directory listing for /","failed":false}`,
		`{"input":"203.0.113.90:8443","url":"https://203.0.113.90:8443","status_code":401,"title":"Admin","failed":false}`,
	}, "\n")+"\n")
	s2 := h.scan(p.ID)
	rows, err := h.pool.Query(context.Background(), `SELECT summary FROM events WHERE scan_id=$1 AND type='PORT_OPENED' ORDER BY summary`, s2.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		got = append(got, s)
	}
	wantEq(t, "port alerts", got, []string{
		"Port 443 is now open on 203.0.113.90 — a web server answers there over plain HTTP (200, “Directory listing for /”)",
		"Port 6379 is now open on 203.0.113.90 (usually redis)",
		"Port 8443 is now open on 203.0.113.90 — a web server answers there over HTTPS (401, “Admin”)",
		"Port 9000 is now open on 203.0.113.90 (no web server answered there; the port number is usually http-alt)",
	})
}

// nmapReport builds a report in the format Nmap 7.99 printed.
func nmapReport(hosts ...string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><nmaprun scanner="nmap" version="7.99">` + strings.Join(hosts, "") + `</nmaprun>` + "\n"
}

func TestServiceScanIdentifiesNonWebPortsAndReportsMisconfigurations(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: true, Config: []byte("{}"), ID: "nmap"}); err != nil {
		t.Fatal(err)
	}
	p := h.addressProject("Svc", 3, map[string]string{"203.0.113.25": "ip_address", "203.0.113.26": "ip_address"}, map[string]bool{"screenshot": false, "nuclei": false, "dnsx-ptr": false})
	testdb.Put(t, h.bin, "naabu.jsonl", strings.Join([]string{
		`{"ip":"203.0.113.25","port":22,"protocol":"tcp"}`, `{"ip":"203.0.113.25","port":25,"protocol":"tcp"}`, `{"ip":"203.0.113.25","port":8080,"protocol":"tcp"}`,
		`{"ip":"203.0.113.26","port":443,"protocol":"tcp"}`,
	}, "\n")+"\n")
	// 8080 on .25 and 443 on .26 are web servers: the service scan leaves them alone.
	testdb.Put(t, h.bin, "httpx.jsonl", `{"input":"203.0.113.25:8080","url":"http://203.0.113.25:8080","status_code":200,"title":"App","failed":false}`+"\n"+
		`{"input":"203.0.113.26","url":"https://203.0.113.26","status_code":200,"title":"Shop","failed":false}`+"\n")
	relay := `<host><address addr="203.0.113.25" addrtype="ipv4"/><ports>` +
		`<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1" method="probed"/></port>` +
		`<port protocol="tcp" portid="25"><state state="open"/><service name="smtp" product="Postfix smtpd" method="probed"/><script id="smtp-commands" output="mail.corp.test, PIPELINING"/><script id="smtp-open-relay" output="Server is an open relay (16/16 tests)"/></port>` +
		`</ports></host>`
	testdb.Put(t, h.bin, "nmap.xml", nmapReport(relay))
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s %s\n%s", s.State, s.Error, s.Stats, h.logs)
	}
	ex := h.execs(s.ID)["nmap:identify services on open ports"]
	if ex.State != "COMPLETED" || ex.Findings != 1 || !strings.Contains(ex.Detail, "1 of 1 address(es) examined on 2 port(s): 2 open port(s) looked at, 2 identified, 1 finding(s)") {
		t.Fatalf("service scan: %+v", ex)
	}
	// Only the address with non-web ports is examined, and only on those ports.
	nt, _ := os.ReadFile(filepath.Join(h.bin, "nmap.targets"))
	argv, _ := os.ReadFile(filepath.Join(h.bin, "nmap.argv"))
	if strings.TrimSpace(string(nt)) != "203.0.113.25" || !strings.Contains(string(argv), " -p 22,25 ") || !strings.Contains(string(argv), "-sT") {
		t.Errorf("targets %q, argv %s", nt, argv)
	}
	prof := h.profile(p.ID, "203.0.113.25")
	ps := strings.ReplaceAll(string(prof.PortServices), " ", "")
	for _, want := range []string{`"port":22`, `"product":"OpenSSH"`, `"version":"8.9p1"`, `"port":25`, `"id":"smtp-open-relay"`, `Serverisanopenrelay(16/16tests)`} {
		if !strings.Contains(ps, want) {
			t.Errorf("stored services lack %s: %s", want, prof.PortServices)
		}
	}
	if strings.Contains(ps, `"port":8080`) || prof.ServicesCheckedAt == nil {
		t.Errorf("stored services: %s (checked %v)", prof.PortServices, prof.ServicesCheckedAt)
	}
	if got := strings.Join(prof.Services, ","); !strings.Contains(got, "smtp") || !strings.Contains(got, "ssh") {
		t.Errorf("filter names: %s", got)
	}
	// The open relay is a finding, announced once.
	type vuln struct{ tpl, name, sev, at, status string }
	vulns := func() []vuln {
		rows, err := h.pool.Query(ctx, `SELECT template_id, name, severity, matched_at, status FROM vulnerabilities WHERE project_id=$1 ORDER BY template_id`, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []vuln
		for rows.Next() {
			var v vuln
			rows.Scan(&v.tpl, &v.name, &v.sev, &v.at, &v.status)
			out = append(out, v)
		}
		return out
	}
	if v := vulns(); len(v) != 1 || v[0] != (vuln{"nmap/smtp-open-relay", "Open mail relay", "high", "tcp://203.0.113.25:25", "open"}) {
		t.Fatalf("findings: %+v", v)
	}
	if ev := strings.Join(h.events(p.ID, &s.ID, false), "; "); !strings.Contains(ev, "VULNERABILITY_FOUND 203.0.113.25") {
		t.Errorf("events: %s", ev)
	}
	s2 := h.scan(p.ID)
	if ev := strings.Join(h.events(p.ID, &s2.ID, false), "; "); strings.Contains(ev, "VULNERABILITY_FOUND") {
		t.Errorf("the same finding was announced again: %s", ev)
	}
	// The relay is closed: after the configured number of checks the finding is resolved.
	fixed := strings.Replace(relay, "Server is an open relay (16/16 tests)", "Server doesn&apos;t seem to be an open relay, all tests failed", 1)
	testdb.Put(t, h.bin, "nmap.xml", nmapReport(fixed))
	var last db.GetScanRow
	for i := 0; i < 3; i++ {
		last = h.scan(p.ID)
	}
	if v := vulns(); len(v) != 1 || v[0].status != "resolved" {
		t.Errorf("after the relay was closed: %+v", v)
	}
	if ev := strings.Join(h.events(p.ID, &last.ID, false), "; "); !strings.Contains(ev, "VULNERABILITY_RESOLVED 203.0.113.25") {
		t.Errorf("events of the resolving scan: %s", ev)
	}
	// A report that cannot be read fails the step and changes nothing.
	testdb.Put(t, h.bin, "nmap.xml", "<nmaprun><host>")
	s3 := h.scan(p.ID)
	if ex := h.execs(s3.ID)["nmap:identify services on open ports"]; ex.State != "FAILED" || !strings.Contains(ex.Detail, "could not be read") {
		t.Errorf("unreadable report: %+v", ex)
	}
	// A project that does not permit vulnerability checks never runs it.
	q := h.addressProject("SvcProbeOnly", 2, map[string]string{"203.0.113.27": "ip_address"}, map[string]bool{"screenshot": false, "dnsx-ptr": false})
	testdb.Put(t, h.bin, "naabu.jsonl", `{"ip":"203.0.113.27","port":22,"protocol":"tcp"}`+"\n")
	s4 := h.scan(q.ID)
	if _, planned := h.execs(s4.ID)["nmap:identify services on open ports"]; planned {
		t.Error("the service scan must not run in a project limited to probing")
	}
}

// A host found in an address range is announced on Telegram in a message of its own, like a new
// subdomain, with what the service scan found; the digest does not list it a second time.
func TestTelegramChannelGetsOneCardPerNewAddressHost(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.q.UpdateTool(ctx, db.UpdateToolParams{Enabled: true, Config: []byte("{}"), ID: "nmap"}); err != nil {
		t.Fatal(err)
	}
	p := h.addressProject("RangeCards", 3, map[string]string{"203.0.113.24/30": "cidr"}, map[string]bool{"screenshot": false, "nuclei": false, "dnsx-ptr": false})
	chID := uuid.Must(uuid.NewV7())
	sealed, _ := h.box.Seal([]byte("123:token"), "channel:"+chID.String())
	if _, err := h.q.CreateChannel(ctx, db.CreateChannelParams{ID: chID, Kind: "telegram", Name: "tg", Enabled: true, Config: []byte(`{"chat_id":"-1"}`),
		Secret: sealed, EventTypes: []string{}, MinSeverity: "low", VulnMinSeverity: "medium"}); err != nil {
		t.Fatal(err)
	}
	// The first scan of a project is its baseline and is not announced: here nothing answers yet.
	testdb.Put(t, h.bin, "naabu.jsonl", "")
	testdb.Put(t, h.bin, "nmap.xml", nmapReport())
	if s0 := h.scan(p.ID); s0.State != "COMPLETED" {
		t.Fatalf("baseline scan: %s %s", s0.State, s0.Error)
	}
	testdb.Put(t, h.bin, "naabu.jsonl", `{"ip":"203.0.113.25","port":22,"protocol":"tcp"}`+"\n"+`{"ip":"203.0.113.25","port":25,"protocol":"tcp"}`+"\n"+`{"ip":"203.0.113.26","port":22,"protocol":"tcp"}`+"\n")
	testdb.Put(t, h.bin, "nmap.xml", nmapReport(
		`<host><address addr="203.0.113.25" addrtype="ipv4"/><ports>`+
			`<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1" method="probed"/></port>`+
			`<port protocol="tcp" portid="25"><state state="open"/><service name="smtp" product="Postfix smtpd" method="probed"/><script id="smtp-open-relay" output="Server is an open relay (16/16 tests)"/></port>`+
			`</ports></host>`,
		`<host><address addr="203.0.113.26" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="Dropbear sshd" method="probed"/></port></ports></host>`))
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s\n%s", s.State, s.Error, h.logs)
	}
	bodies := func(kind string) []string {
		rows, err := h.pool.Query(ctx, `SELECT body FROM notification_deliveries WHERE channel_id=$1 AND kind=$2 ORDER BY next_attempt_at, id`, chID, kind)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var b string
			rows.Scan(&b)
			out = append(out, b)
		}
		return out
	}
	cards := bodies("asset")
	if len(cards) != 2 {
		t.Fatalf("%d card(s), want one per new host:\n%s\ndigest: %s", len(cards), strings.Join(cards, "\n---\n"), strings.Join(bodies("scan"), "\n"))
	}
	all := strings.Join(cards, "\n---\n")
	for _, want := range []string{"🆕 <b>New host</b>", "<code>203.0.113.25</code>", "<code>203.0.113.26</code>", "Ports:</b> 22, 25", "Services:</b> 22 OpenSSH 8.9p1, 25 Postfix smtpd",
		"Vulnerabilities:</b> 1 (1 high)", "Services:</b> 22 Dropbear sshd", "none found by Nmap; Nuclei is off in this project"} {
		if !strings.Contains(all, want) {
			t.Errorf("cards lack %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "New subdomain") {
		t.Errorf("an address is not a subdomain:\n%s", all)
	}
	// The digest keeps what is not a card and points at the cards.
	digest := strings.Join(bodies("scan"), "\n")
	if strings.Contains(digest, "New host 203.0.113.25") || strings.Contains(digest, "Open mail relay") {
		t.Errorf("the digest repeats what the cards say:\n%s", digest)
	}
	// The buttons' reports are built from the stored state.
	var id uuid.UUID
	if err := h.pool.QueryRow(ctx, `SELECT id FROM assets WHERE project_id=$1 AND value='203.0.113.25'`, p.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	card, ok, err := notify.LoadAssetCard(ctx, h.q, id)
	if err != nil || !ok || !card.IsAddress || !card.NucleiOff || card.NmapOff || !card.ServicesChecked || len(card.Services) != 2 {
		t.Fatalf("card of an address host: %+v %v %v", card, ok, err)
	}
	nm := card.View(notify.CardActionNmap, time.Now())
	for _, want := range []string{"🛰 <b>Nmap report</b>", "<b>22</b> · OpenSSH 8.9p1 (ssh)", "<b>25</b> · Postfix smtpd (smtp)", "<code>smtp-open-relay</code>", "🔴 <b>HIGH</b> · Open mail relay"} {
		if !strings.Contains(nm, want) {
			t.Errorf("Nmap report lacks %q:\n%s", want, nm)
		}
	}
	if nu := card.View(notify.CardActionDetails, time.Now()); !strings.Contains(nu, "Nuclei is off in this project") || strings.Contains(nu, "Open mail relay") {
		t.Errorf("Nuclei report:\n%s", nu)
	}

	// A later scan: a port opens on one of the known hosts. That host gets a message of its own saying
	// what changed; the other host, on which nothing changed, gets none; no digest repeats it.
	testdb.Put(t, h.bin, "naabu.jsonl", `{"ip":"203.0.113.25","port":22,"protocol":"tcp"}`+"\n"+`{"ip":"203.0.113.25","port":25,"protocol":"tcp"}`+"\n"+`{"ip":"203.0.113.25","port":8025,"protocol":"tcp"}`+"\n"+`{"ip":"203.0.113.26","port":22,"protocol":"tcp"}`+"\n")
	s3 := h.scan(p.ID)
	var changes []string
	rows, err := h.pool.Query(ctx, `SELECT body FROM notification_deliveries WHERE channel_id=$1 AND scan_id=$2 AND kind='asset'`, chID, s3.ID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var b string
		rows.Scan(&b)
		changes = append(changes, b)
	}
	rows.Close()
	if len(changes) != 1 {
		t.Fatalf("%d message(s) for the scan in which one host changed:\n%s\nevents: %s", len(changes), strings.Join(changes, "\n---\n"), strings.Join(h.events(p.ID, &s3.ID, false), "; "))
	}
	for _, want := range []string{"🔔 <b>Changes on a host</b>", "<code>203.0.113.25</code>", "<b>What changed</b>", "• Port 8025 is now open on 203.0.113.25", "Ports:</b> 22, 25, 8025"} {
		if !strings.Contains(changes[0], want) {
			t.Errorf("the host's message lacks %q:\n%s", want, changes[0])
		}
	}
	if strings.Contains(changes[0], "New host") {
		t.Errorf("a known host is not announced as new:\n%s", changes[0])
	}
	var digests int
	var dbody string
	_ = h.pool.QueryRow(ctx, `SELECT count(*), COALESCE(string_agg(body, ' '), '') FROM notification_deliveries WHERE channel_id=$1 AND scan_id=$2 AND kind='scan'`, chID, s3.ID).Scan(&digests, &dbody)
	if strings.Contains(dbody, "8025") {
		t.Errorf("the digest repeats the host's message:\n%s", dbody)
	}
}
