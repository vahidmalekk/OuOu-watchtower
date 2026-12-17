package discovery_test

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/watchtower-easm/watchtower/internal/discovery"
	"github.com/watchtower-easm/watchtower/internal/scansnap"
	"github.com/watchtower-easm/watchtower/internal/scheduler"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/testdb"
)

// These tests are about a scan that does not get to its end in one go: the worker is killed, or
// shut down, or lost for good. Whatever happens, the scan that finally completes must report what a
// scan that was never interrupted reports, and nothing else.

// stopped is what the test's OnStep hook panics with to end a run on the spot, the way a killed
// worker ends: nothing after that point runs, no clean-up, no final bookkeeping.
type stopped struct{ step string }

func (h *harness) queue(projectID uuid.UUID) uuid.UUID {
	h.t.Helper()
	ctx := context.Background()
	p, _ := h.q.GetProject(ctx, projectID)
	s, err := h.q.CreateScan(ctx, db.CreateScanParams{ID: uuid.Must(uuid.NewV7()), ProjectID: projectID, Trigger: "manual",
		IsBaseline: !p.BaselineDone, TimeoutSeconds: 120, MaxAttempts: 3})
	if err != nil {
		h.t.Fatalf("create scan: %v", err)
	}
	return s.ID
}

func (h *harness) claim() db.Scan {
	h.t.Helper()
	s, err := h.q.ClaimScan(context.Background(), db.ClaimScanParams{WorkerID: "test-worker", LeaseSeconds: 60, MaxRunning: 10})
	if err != nil {
		h.t.Fatalf("claim: %v", err)
	}
	return s
}

// killAt runs a claimed scan and kills it when the step whose name starts with step begins. It
// reports whether that step was reached.
func (h *harness) killAt(scan db.Scan, step string) (killed bool) {
	h.t.Helper()
	h.runner.OnStep = func(s string) {
		if strings.HasPrefix(s, step) {
			panic(stopped{s})
		}
	}
	defer func() {
		h.runner.OnStep = nil
		if r := recover(); r != nil {
			if _, ok := r.(stopped); !ok {
				panic(r)
			}
			killed = true
		}
	}()
	h.runner.Run(context.Background(), scan)
	return false
}

// requeue does what the scheduler does with a scan whose worker stopped renewing its lease.
func (h *harness) requeue(scanID uuid.UUID) {
	h.t.Helper()
	const q = "UPDATE scans SET state = 'QUEUED', worker_id = NULL, lease_expires_at = NULL, current_step = '' WHERE id = $1 AND state = 'RUNNING'"
	if _, err := h.pool.Exec(context.Background(), q, scanID); err != nil {
		h.t.Fatal(err)
	}
}

// complete runs a claimed scan to its end and finalizes it.
func (h *harness) complete(scan db.Scan) db.GetScanRow {
	h.t.Helper()
	ctx := context.Background()
	out := h.runner.Run(ctx, scan)
	if owned, err := h.runner.Finalize(ctx, scan, "test-worker", out); err != nil || !owned {
		h.t.Fatalf("finalize: owned=%v err=%v", owned, err)
	}
	row, err := h.q.GetScan(ctx, scan.ID)
	if err != nil {
		h.t.Fatal(err)
	}
	return row
}

func (h *harness) text(query string, args ...any) string {
	h.t.Helper()
	var s string
	if err := h.pool.QueryRow(context.Background(), query, args...).Scan(&s); err != nil {
		h.t.Fatal(err)
	}
	return s
}

func diff(want, got string) string {
	in := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, l := range strings.Split(s, "\n") {
			m[l] = true
		}
		return m
	}
	w, g := in(want), in(got)
	var b strings.Builder
	for _, l := range strings.Split(want, "\n") {
		if !g[l] {
			b.WriteString("  missing:    " + l + "\n")
		}
	}
	for _, l := range strings.Split(got, "\n") {
		if !w[l] {
			b.WriteString("  unexpected: " + l + "\n")
		}
	}
	return b.String()
}

// pictureSQL describes a project after a scan in a form that two separate databases can be compared
// by: names instead of IDs, no clock times. It covers the inventory, what the scan reported (events)
// and what it queued for sending (deliveries).
const pictureSQL = `
SELECT COALESCE(string_agg(line, E'\n' ORDER BY line), '') FROM (
  SELECT 'asset ' || a.type || ' ' || a.value || ' ' || a.status || ' ' || a.verification || ' ' || a.scope_status
         || ' missed=' || a.missed_checks || ' generation=' || a.generation || ' ' || a.attributes::text AS line
  FROM assets a WHERE a.project_id = $1
  UNION ALL
  SELECT 'profile ' || a.value || ' ports_checked=' || (hp.ports_checked_at IS NOT NULL) || ' http_checked=' || (hp.http_checked_at IS NOT NULL) || ' '
         || (to_jsonb(hp) - ARRAY['asset_id','project_id','updated_at','http_checked_at','ports_checked_at','services_checked_at','vuln_checked_at','vuln_scan_id'])::text
  FROM host_profiles hp JOIN assets a ON a.id = hp.asset_id WHERE hp.project_id = $1
  UNION ALL
  SELECT 'source ' || a.value || ' ' || s.tool_id || '/' || s.provider || ' count=' || s.observation_count
  FROM asset_sources s JOIN assets a ON a.id = s.asset_id WHERE a.project_id = $1
  UNION ALL
  SELECT 'observations ' || a.value || ' ' || o.tool_id || '/' || o.provider || ' ' || count(*)
  FROM observations o JOIN assets a ON a.id = o.asset_id WHERE o.project_id = $1 AND o.scan_id = $2 GROUP BY a.value, o.tool_id, o.provider
  UNION ALL
  SELECT 'relation ' || f.value || ' ' || r.type || ' ' || t.value FROM asset_relationships r
  JOIN assets f ON f.id = r.from_asset_id JOIN assets t ON t.id = r.to_asset_id WHERE f.project_id = $1
  UNION ALL
  SELECT 'target ' || t.type || ' ' || t.value FROM targets t WHERE t.project_id = $1
  UNION ALL
  SELECT 'event ' || e.type || ' ' || COALESCE(a.value, '-') || ' ' || e.severity || ' baseline=' || e.baseline || ' ' || e.summary
  FROM events e LEFT JOIN assets a ON a.id = e.asset_id WHERE e.project_id = $1 AND e.scan_id = $2
  UNION ALL
  SELECT 'delivery ' || d.kind || ' events=' || d.event_count || ' ' || regexp_replace(d.body, '[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}(:[0-9]{2})?', 'TIME', 'g')
  FROM notification_deliveries d WHERE d.scan_id = $2
) x`

func (h *harness) picture(projectID, scanID uuid.UUID) string {
	h.t.Helper()
	return h.text(pictureSQL, projectID, scanID)
}

// stateSQL is every row a scan may change, exactly as stored (same database before and after). A
// finding's triage is left out: it is a person's decision and a restore must not touch it.
const stateSQL = `
SELECT COALESCE(string_agg(line, E'\n' ORDER BY line), '') FROM (
  SELECT 'assets ' || to_jsonb(a)::text AS line FROM assets a WHERE a.project_id = $1
  UNION ALL SELECT 'host_profiles ' || to_jsonb(hp)::text FROM host_profiles hp WHERE hp.project_id = $1
  UNION ALL SELECT 'vulnerabilities ' || (to_jsonb(v) - ARRAY['triage','triage_note','triage_by','triage_at'])::text FROM vulnerabilities v WHERE v.project_id = $1
  UNION ALL SELECT 'host_vhosts ' || to_jsonb(vh)::text FROM host_vhosts vh WHERE vh.project_id = $1
  UNION ALL SELECT 'targets ' || to_jsonb(t)::text FROM targets t WHERE t.project_id = $1
  UNION ALL SELECT 'asset_sources ' || to_jsonb(s)::text FROM asset_sources s JOIN assets a ON a.id = s.asset_id WHERE a.project_id = $1
  UNION ALL SELECT 'asset_relationships ' || to_jsonb(r)::text FROM asset_relationships r JOIN assets a ON a.id = r.from_asset_id WHERE a.project_id = $1
  UNION ALL SELECT 'events ' || e.id::text FROM events e WHERE e.project_id = $1
  UNION ALL SELECT 'observations ' || o.id::text FROM observations o WHERE o.project_id = $1
  UNION ALL SELECT 'sightings ' || s.vulnerability_id::text || ' ' || s.scan_id::text FROM vulnerability_sightings s
            JOIN vulnerabilities v ON v.id = s.vulnerability_id WHERE v.project_id = $1
) x`

func (h *harness) state(projectID uuid.UUID) string {
	h.t.Helper()
	return h.text(stateSQL, projectID)
}

// recoveryProject creates a project that probes its hosts, with a channel that is told everything,
// and runs its first scan. change switches the replayed tool output to the "next day": a new
// subdomain, an address that moved, a name that is gone, a port that opened, one that closed, and a
// web server that started failing.
func recoveryProject(t *testing.T, h *harness) (p db.Project, change func()) {
	t.Helper()
	p, change = recoveryFixtures(t, h)
	if s := h.scan(p.ID); s.State != "COMPLETED" {
		t.Fatalf("first scan: %s %s", s.State, s.Stats)
	}
	return p, change
}

// recoveryFixtures is recoveryProject before its first scan.
func recoveryFixtures(t *testing.T, h *harness) (p db.Project, change func()) {
	t.Helper()
	ctx := context.Background()
	p = h.project("Recover", 2, 2, []string{"corp.test"}, nil, nil)
	chID := uuid.Must(uuid.NewV7())
	sealed, _ := h.box.Seal([]byte("https://chat.example.com/hooks/x"), "channel:"+chID.String())
	if _, err := h.q.CreateChannel(ctx, db.CreateChannelParams{ID: chID, Kind: "mattermost", Name: "all", Enabled: true, Config: []byte("{}"),
		Secret: sealed, EventTypes: []string{}, MinSeverity: "low", VulnMinSeverity: "medium"}); err != nil {
		t.Fatal(err)
	}
	sub := func(names ...string) string {
		var b strings.Builder
		for _, n := range names {
			b.WriteString(`{"host":"` + n + `.corp.test","input":"corp.test","sources":["crtsh"]}` + "\n")
		}
		return b.String()
	}
	lines := func(l ...string) string { return strings.Join(l, "\n") + "\n" }
	testdb.Put(t, h.bin, "subfinder.jsonl", sub("web", "api", "old"))
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.5")+rec("web.corp.test", "a", "203.0.113.10")+
		rec("api.corp.test", "a", "203.0.113.20")+rec("old.corp.test", "a", "203.0.113.30"))
	testdb.Put(t, h.bin, "naabu.jsonl", lines(
		`{"host":"web.corp.test","ip":"203.0.113.10","port":80,"protocol":"tcp"}`,
		`{"host":"web.corp.test","ip":"203.0.113.10","port":5432,"protocol":"tcp"}`,
		`{"host":"api.corp.test","ip":"203.0.113.20","port":443,"protocol":"tcp"}`))
	testdb.Put(t, h.bin, "httpx.jsonl", lines(
		`{"input":"web.corp.test","url":"http://web.corp.test","status_code":200,"title":"Shop","webserver":"nginx","tech":["Nginx:1.30.6"],"failed":false}`,
		`{"input":"api.corp.test","url":"https://api.corp.test","status_code":200,"title":"API","webserver":"nginx","failed":false}`))
	change = func() {
		testdb.Put(t, h.bin, "subfinder.jsonl", sub("web", "api", "old", "new"))
		testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.5")+rec("web.corp.test", "a", "203.0.113.10")+
			rec("api.corp.test", "a", "203.0.113.21")+rec("new.corp.test", "a", "203.0.113.40"))
		testdb.Put(t, h.bin, "nxdomain.jsonl", nx("old.corp.test"))
		testdb.Put(t, h.bin, "naabu.jsonl", lines(
			`{"host":"web.corp.test","ip":"203.0.113.10","port":80,"protocol":"tcp"}`,
			`{"host":"web.corp.test","ip":"203.0.113.10","port":8080,"protocol":"tcp"}`,
			`{"host":"api.corp.test","ip":"203.0.113.21","port":443,"protocol":"tcp"}`,
			`{"host":"new.corp.test","ip":"203.0.113.40","port":22,"protocol":"tcp"}`))
		testdb.Put(t, h.bin, "httpx.jsonl", lines(
			`{"input":"web.corp.test","url":"http://web.corp.test","status_code":503,"title":"Unavailable","webserver":"nginx","tech":["Nginx:1.30.6"],"failed":false}`,
			`{"input":"api.corp.test","url":"https://api.corp.test","status_code":200,"title":"API","webserver":"nginx","failed":false}`))
	}
	return p, change
}

// The steps of a scan of recoveryProject, in order. A scan is killed at the start of each in turn.
var recoverySteps = []string{
	"Finding the domains",
	"Checking for wildcard",
	"Enumerating subdomains",
	"Trying variations",
	"Resolving hostnames",
	"Confirming names",
	"Scanning open ports",
	"Probing HTTP",
	"Taking screenshots",
}

// uninterrupted returns the picture of the second scan of recoveryProject when nothing goes wrong.
func uninterrupted(t *testing.T, changed bool) string {
	t.Helper()
	h := newHarness(t)
	p, change := recoveryProject(t, h)
	if changed {
		change()
	}
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("uninterrupted scan: %s %s", s.State, s.Stats)
	}
	return h.picture(p.ID, s.ID)
}

func TestAScanKilledAtAnyStepReportsWhatAnUninterruptedScanReports(t *testing.T) {
	want := uninterrupted(t, true)
	// The scenario is only worth something if the uninterrupted scan reports all of these.
	for _, line := range []string{
		"event ASSET_DISCOVERED new.corp.test", "event IP_ADDRESS_CHANGED api.corp.test", "event PORT_OPENED web.corp.test",
		"event HTTP_STATUS_CHANGED web.corp.test", "asset subdomain old.corp.test active verified in_scope missed=1",
		// Port 5432 was missed once of the two times it takes: counted, not closed. A restart that
		// counted it twice would close it.
		`"port_misses": {"5432": 1}`,
		"delivery scan events=",
	} {
		if !strings.Contains(want, line) {
			t.Fatalf("the uninterrupted scan lacks %q:\n%s", line, want)
		}
	}
	if strings.Contains(want, "ASSET_INACTIVE") {
		t.Fatalf("old.corp.test must not be inactive after one missed check of two:\n%s", want)
	}
	for _, step := range recoverySteps {
		t.Run(step, func(t *testing.T) {
			h := newHarness(t)
			p, change := recoveryProject(t, h)
			change()
			id := h.queue(p.ID)
			if !h.killAt(h.claim(), step) {
				t.Fatalf("the scan never reached the step %q", step)
			}
			h.requeue(id)
			again := h.claim()
			if again.ID != id || again.Attempt != 2 {
				t.Fatalf("second claim: scan %s attempt %d", again.ID, again.Attempt)
			}
			s := h.complete(again)
			if s.State != "COMPLETED" {
				t.Fatalf("resumed scan: %s %s", s.State, s.Stats)
			}
			if got := h.picture(p.ID, id); got != want {
				t.Errorf("killed at %q, the scan ended differently from an uninterrupted one:\n%s", step, diff(want, got))
			}
			if !strings.Contains(string(s.Stats), "restarted_from_snapshot") {
				t.Errorf("the statistics do not say that the scan started again: %s", s.Stats)
			}
			if n := h.one("SELECT count(*) FROM scan_snapshots"); n != 0 {
				t.Errorf("%d saved rows left after the scan ended", n)
			}
		})
	}
}

// Nothing changed between two scans: a restart in the middle must not invent a change.
func TestARestartedScanOfAnUnchangedProjectReportsNoChange(t *testing.T) {
	want := uninterrupted(t, false)
	if strings.Contains(want, "event PORT_") || strings.Contains(want, "event HTTP_") || strings.Contains(want, "event ASSET_") || strings.Contains(want, "delivery ") {
		t.Fatalf("an unchanged project produced changes even without a restart:\n%s", want)
	}
	for _, step := range []string{"Resolving hostnames", "Scanning open ports", "Probing HTTP", "Taking screenshots"} {
		h := newHarness(t)
		p, _ := recoveryProject(t, h)
		id := h.queue(p.ID)
		// Killed twice, at this step and then early in the next run, before it gets through.
		if !h.killAt(h.claim(), step) {
			t.Fatalf("the scan never reached %q", step)
		}
		h.requeue(id)
		if !h.killAt(h.claim(), "Checking for wildcard") {
			t.Fatal("the second run never reached the wildcard check")
		}
		h.requeue(id)
		s := h.complete(h.claim())
		if got := h.picture(p.ID, id); s.State != "COMPLETED" || got != want {
			t.Errorf("restarted at %q: state %s\n%s", step, s.State, diff(want, got))
		}
	}
}

// A worker that is shut down hands its scan back; the scan then runs again from the saved state.
func TestAScanHandedBackAtShutdownStartsAgainCleanly(t *testing.T) {
	want := uninterrupted(t, true)
	h := newHarness(t)
	p, change := recoveryProject(t, h)
	change()
	id := h.queue(p.ID)
	first := h.claim()
	ctx, cancel := context.WithCancelCause(context.Background())
	h.runner.OnStep = func(s string) {
		if strings.HasPrefix(s, "Probing HTTP") {
			cancel(discovery.ErrShutdown)
		}
	}
	out := h.runner.Run(ctx, first)
	h.runner.OnStep = nil
	if out.State != discovery.StateReleased {
		t.Fatalf("outcome of a scan interrupted by shutdown: %s", out.State)
	}
	if owned, err := h.runner.Finalize(context.Background(), first, "test-worker", out); err != nil || !owned {
		t.Fatalf("hand-back: owned=%v err=%v", owned, err)
	}
	if n := h.one("SELECT count(*) FROM scan_snapshots WHERE scan_id = $1", id); n == 0 {
		t.Fatal("the saved state was removed although the scan will run again")
	}
	s := h.complete(h.claim())
	if got := h.picture(p.ID, id); s.State != "COMPLETED" || got != want {
		t.Errorf("after a hand-back: state %s\n%s", s.State, diff(want, got))
	}
}

// A scan whose worker is lost for good is failed by the scheduler. What its runs stored was never
// reported, so the project goes back to the state before it, and the next scan reports everything.
func TestAScanGivenUpAfterALostWorkerLeavesTheStateBeforeIt(t *testing.T) {
	want := uninterrupted(t, true)
	h := newHarness(t)
	ctx := context.Background()
	p, change := recoveryProject(t, h)
	before := h.state(p.ID)
	change()
	id := h.queue(p.ID)
	if !h.killAt(h.claim(), "Taking screenshots") {
		t.Fatal("the scan never reached the screenshots")
	}
	if h.state(p.ID) == before {
		t.Fatal("the killed run stored nothing: the test would prove nothing")
	}
	const expire = "UPDATE scans SET lease_expires_at = now() - interval '1 minute', attempt = max_attempts WHERE id = $1"
	if _, err := h.pool.Exec(ctx, expire, id); err != nil {
		t.Fatal(err)
	}
	sched := &scheduler.Scheduler{Pool: h.pool, Log: slog.New(slog.NewJSONHandler(io.Discard, nil)), Interval: time.Minute, ScanTimeout: time.Hour, MaxAttempts: 2}
	if err := sched.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	row, err := h.q.GetScan(ctx, id)
	if err != nil || row.State != "FAILED" {
		t.Fatalf("the lost scan: %s (%v)", row.State, err)
	}
	// The inventory is as before. The one event the scan leaves is the alert that says it failed
	// and what was done about it; until 17 December 2026 such a scan left no trace for people.
	if got := withoutEvents(h.state(p.ID)); got != withoutEvents(before) {
		t.Errorf("after the scan was given up the project is not in the state before it:\n%s", diff(withoutEvents(before), got))
	}
	if got := h.text("SELECT COALESCE(string_agg(type || ': ' || summary, '; '), '') FROM events WHERE scan_id = $1", id); !strings.HasPrefix(got, "SCAN_FAILED: ") ||
		!strings.Contains(got, "put back to the state before the scan") || strings.Contains(got, ";") {
		t.Errorf("events of the scan that was given up: %q", got)
	}
	if n := h.one("SELECT count(*) FROM scan_snapshots"); n != 0 {
		t.Errorf("%d saved rows left", n)
	}
	// The next scan finds and reports everything the lost one would have.
	next := h.scan(p.ID)
	if got := h.picture(p.ID, next.ID); next.State != "COMPLETED" || got != want {
		t.Errorf("the scan after a lost one: state %s\n%s", next.State, diff(want, got))
	}
}

// The saved state can be lost (PostgreSQL empties the table after a crash of the database server).
// Then nothing is put back and nothing is removed: the scan says so and is marked as partial.
// Restore must bring back every column of every table a scan writes. This test changes rows the way
// scans do, including findings and virtual hosts, and compares the whole rows before and after. A
// column added later that a scan changes and the restore does not cover makes it fail.
func TestRestoreBringsBackExactlyTheStateBeforeTheScan(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p, change := recoveryProject(t, h)
	var web uuid.UUID
	if err := h.pool.QueryRow(ctx, "SELECT id FROM assets WHERE project_id = $1 AND value = 'web.corp.test'", p.ID).Scan(&web); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// A finding and a virtual host from an earlier scan.
	oldVuln, oldVhost := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	exec("INSERT INTO vulnerabilities (id, project_id, asset_id, template_id, matcher, matched_at, endpoint, name, severity, description, tags) "+
		"VALUES ($1, $2, $3, 'exposed-config', '', 'http://web.corp.test/.env', 'http://web.corp.test', 'Exposed configuration file', 'medium', 'Details.', '{exposure}')", oldVuln, p.ID, web)
	exec("INSERT INTO host_vhosts (id, project_id, asset_id, ip, port, scheme, kind, status, title, bytes) "+
		"VALUES ($1, $2, $3, '203.0.113.10', 80, 'http', 'hidden', 200, 'Hidden', 1234)", oldVhost, p.ID, web)
	before := h.state(p.ID)

	change()
	id := h.queue(p.ID)
	if !h.killAt(h.claim(), "Taking screenshots") {
		t.Fatal("the scan never reached the screenshots")
	}
	// What the later steps of a scan do to findings and virtual hosts, written as they write it; and
	// what a person may do meanwhile: mark the finding as an accepted risk.
	exec("UPDATE vulnerabilities SET status = 'resolved', misses = 3, generation = generation + 1, resolved_at = now(), last_seen_at = now(), "+
		"last_scan_id = $2, matched_at = 'http://web.corp.test/other', name = 'Renamed', severity = 'high', description = 'Changed.', tags = '{x}', "+
		"refs = '{https://example.org}', extracted = '{secret}', templates_version = 'v99', engine_version = '9.9.9' WHERE id = $1", oldVuln, id)
	exec("UPDATE vulnerabilities SET triage = 'accepted_risk', triage_note = 'known', triage_at = now() WHERE id = $1", oldVuln)
	exec("INSERT INTO vulnerabilities (id, project_id, asset_id, template_id, matcher, matched_at, endpoint, name, severity, first_scan_id, last_scan_id) "+
		"VALUES ($1, $2, $3, 'new-finding', '', 'http://web.corp.test/x', 'http://web.corp.test', 'New finding', 'high', $4, $4)", uuid.Must(uuid.NewV7()), p.ID, web, id)
	exec("INSERT INTO vulnerability_sightings (vulnerability_id, scan_id) VALUES ($1, $2)", oldVuln, id)
	exec("UPDATE host_vhosts SET status = 500, title = 'Changed', bytes = 1, last_seen_at = now(), scan_id = $2 WHERE id = $1", oldVhost, id)
	exec("INSERT INTO host_vhosts (id, project_id, asset_id, ip, port, scheme, kind, status, scan_id) "+
		"VALUES ($1, $2, $3, '203.0.113.10', 8080, 'http', 'origin', 200, $4)", uuid.Must(uuid.NewV7()), p.ID, web, id)
	if h.state(p.ID) == before {
		t.Fatal("nothing changed: the test would prove nothing")
	}

	restored, err := scansnap.Prepare(ctx, h.pool, id, p.ID, 2)
	if err != nil || !restored {
		t.Fatalf("restore: restored=%v err=%v", restored, err)
	}
	if got := h.state(p.ID); got != before {
		t.Errorf("the restored state differs from the state before the scan:\n%s", diff(before, got))
	}
	// A person's decision made while the scan ran is theirs to keep.
	if triage := h.text("SELECT triage || ' ' || triage_note FROM vulnerabilities WHERE id = $1", oldVuln); triage != "accepted_risk known" {
		t.Errorf("triage after the restore: %q", triage)
	}
	// Restoring a second time changes nothing.
	if restored, err := scansnap.Prepare(ctx, h.pool, id, p.ID, 2); err != nil || !restored || h.state(p.ID) != before {
		t.Errorf("second restore: restored=%v err=%v", restored, err)
	}
}

// A scan that is cancelled or handed back while it is still being prepared (the TLD brute force runs
// then) is a cancelled or interrupted scan. It used to be stored as failed, with the text of whatever
// database call was running, and raised a high-severity "scan failed" alert.
func TestAScanStoppedWhileItIsPreparedIsNotAFailedScan(t *testing.T) {
	for cause, want := range map[error]string{discovery.ErrUserCancelled: "CANCELLED", discovery.ErrShutdown: discovery.StateReleased} {
		h := newHarness(t)
		h.tldConfig(`{"all_endings": false}`)
		p := h.project("Prep", 1, 3, []string{"shop.test"}, nil, map[string]bool{"tld-bruteforce": true})
		testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "203.0.113.1", "ns", "ns1.registrar.test"))
		h.queue(p.ID)
		scan := h.claim()
		ctx, cancel := context.WithCancelCause(context.Background())
		reached := false
		h.runner.OnStep = func(s string) {
			if strings.HasPrefix(s, "Looking for the domains under other endings") {
				reached = true
				cancel(cause)
			}
		}
		out := h.runner.Run(ctx, scan)
		h.runner.OnStep = nil
		if !reached {
			t.Fatal("the TLD brute force never started")
		}
		if out.State != want {
			t.Errorf("stopped with %q while being prepared: outcome %s (%s), want %s", cause, out.State, out.Error, want)
		}
		if owned, err := h.runner.Finalize(context.Background(), scan, "test-worker", out); err != nil || !owned {
			t.Fatalf("finalize: owned=%v err=%v", owned, err)
		}
		if n := h.one("SELECT count(*) FROM events WHERE project_id = $1 AND type = 'SCAN_FAILED'", p.ID); n != 0 {
			t.Errorf("stopped with %q: a scan-failed event was raised", cause)
		}
	}
}

// A host that moves back and forth between the same two addresses is reported every time it moves.
// The event's key had no scan in it, so the second move to an address looked like a repeat of the
// first and was dropped without a trace.
func TestAnAddressThatMovesBackAndForthIsReportedEachTime(t *testing.T) {
	h := newHarness(t)
	p := h.project("Flip", 1, 1, []string{"flip.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"www.flip.test","input":"flip.test","sources":["crtsh"]}`+"\n")
	at := func(ip, gone string) {
		testdb.Put(t, h.bin, "records.jsonl", rec("flip.test", "a", "203.0.113.1")+rec("www.flip.test", "a", ip))
		_ = gone
	}
	moved := func(scanID uuid.UUID) int {
		return h.one("SELECT count(*) FROM events WHERE scan_id = $1 AND type = 'IP_ADDRESS_CHANGED'", scanID)
	}
	at("203.0.113.10", "")
	h.scan(p.ID) // the project's first scan
	for i, ip := range []string{"203.0.113.20", "203.0.113.10", "203.0.113.20", "203.0.113.10"} {
		at(ip, "")
		s := h.scan(p.ID)
		if s.State != "COMPLETED" {
			t.Fatalf("scan %d: %s %s", i+2, s.State, s.Stats)
		}
		if n := moved(s.ID); n == 0 {
			t.Errorf("scan %d: www.flip.test moved to %s and no address change was reported", i+2, ip)
		}
	}
}
