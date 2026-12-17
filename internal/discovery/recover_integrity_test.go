package discovery_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/scansnap"

)

// These tests are about what must hold when recovery itself goes wrong, and about what people did
// while a scan was waiting to run again. They were written from the independent review of
// 17 December 2026 (release blockers 1 and 2) and failed before the changes they belong to.

// owner opens a connection as the database owner, for faults the application role cannot cause.
func (h *harness) owner() *pgx.Conn {
	h.t.Helper()
	cfg, err := pgx.ParseConfig(os.Getenv("WATCHTOWER_TEST_DATABASE_URL"))
	if err != nil {
		h.t.Fatal(err)
	}
	cfg.Database = h.pool.Config().ConnConfig.Database
	c, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

func (h *harness) exec(sql string, args ...any) {
	h.t.Helper()
	if _, err := h.pool.Exec(context.Background(), sql, args...); err != nil {
		h.t.Fatal(err)
	}
}

// withoutEvents is state() without the event lines: a failed scan adds its "scan failed" event.
func withoutEvents(state string) string {
	var keep []string
	for _, l := range strings.Split(state, "\n") {
		if !strings.HasPrefix(l, "events ") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

// A scan that starts again and finds the state saved before it gone, or incomplete, knows nothing
// certain about the project: the interrupted run changed it, and what it changed was never reported
// in full. Such a scan must not end as a usable result. It fails, says why, changes nothing more,
// announces no changes, and the project's next scan sets a new starting point.
func TestAScanWhoseSavedStateIsLostFailsAndTheProjectGetsANewStartingPoint(t *testing.T) {
	damage := map[string]string{
		"missing":    "DELETE FROM scan_snapshots WHERE scan_id = $1",
		"incomplete": "DELETE FROM scan_snapshots WHERE scan_id = $1 AND kind = 'profile'",
		// What a scan that ran across the upgrade looks like: it stored results, and has no saved state.
		"never saved": "WITH gone AS (DELETE FROM scan_snapshots WHERE scan_id = $1) UPDATE scans SET snapshot_at = NULL, snapshot_rows = NULL WHERE id = $1",
	}
	for name, sql := range damage {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			ctx := context.Background()
			p, change := recoveryProject(t, h)
			var web uuid.UUID
			if err := h.pool.QueryRow(ctx, "SELECT id FROM assets WHERE project_id = $1 AND value = 'web.corp.test'", p.ID).Scan(&web); err != nil {
				t.Fatal(err)
			}
			finding := uuid.Must(uuid.NewV7())
			h.exec("INSERT INTO vulnerabilities (id, project_id, asset_id, template_id, matcher, matched_at, endpoint, name, severity) "+
				"VALUES ($1, $2, $3, 'exposed-config', '', 'http://web.corp.test/.env', 'http://web.corp.test', 'Exposed configuration file', 'medium')", finding, p.ID, web)
			change()
			id := h.queue(p.ID)
			if !h.killAt(h.claim(), "Probing HTTP") {
				t.Fatal("the scan never reached the HTTP probe")
			}
			h.exec(sql, id)
			before := h.state(p.ID)
			h.requeue(id)
			s := h.complete(h.claim())

			if s.State != "FAILED" {
				t.Errorf("state %s, want FAILED: a scan that cannot tell what it changed is not a usable result. %s", s.State, s.Stats)
			}
			if !strings.Contains(s.Error, "saved before") {
				t.Errorf("the scan does not say why it failed: %q", s.Error)
			}
			if got := h.text("SELECT recovery FROM scans WHERE id = $1", id); got != "lost" {
				t.Errorf("recovery status %q, want lost", got)
			}
			if got := withoutEvents(h.state(p.ID)); got != withoutEvents(before) {
				t.Errorf("the scan changed the inventory after it had found its saved state lost:\n%s", diff(withoutEvents(before), got))
			}
			if h.text("SELECT status FROM vulnerabilities WHERE id = $1", finding) != "open" {
				t.Error("an open finding was closed by a scan that could not recover")
			}
			if h.text("SELECT baseline_done::text FROM projects WHERE id = $1", p.ID) != "false" {
				t.Error("the project still counts as having a trusted starting point")
			}
			// What is sent: that the scan failed, and nothing that reads like a list of changes.
			if n := h.one("SELECT count(*) FROM notification_deliveries WHERE scan_id = $1", id); n != 1 {
				t.Fatalf("%d deliveries, want one (the failure)", n)
			}
			body := h.text("SELECT body FROM notification_deliveries WHERE scan_id = $1", id)
			if !strings.Contains(body, "saved before") || strings.Contains(body, "new.corp.test") || strings.Contains(body, "8080") {
				t.Errorf("the message of a scan that could not recover:\n%s", body)
			}
			if n := h.one("SELECT count(*) FROM scan_snapshots"); n != 0 {
				t.Errorf("%d saved rows left", n)
			}
			// The next scan is a new starting point: it completes, and announces no change.
			next := h.scan(p.ID)
			if next.State != "COMPLETED" || !next.IsBaseline {
				t.Errorf("next scan: %s baseline=%v %s", next.State, next.IsBaseline, next.Stats)
			}
			if n := h.one("SELECT count(*) FROM notification_deliveries WHERE scan_id = $1", next.ID); n != 0 {
				t.Errorf("the scan that set the new starting point queued %d messages", n)
			}
			if h.text("SELECT baseline_done::text FROM projects WHERE id = $1", p.ID) != "true" {
				t.Error("the project has no starting point after a complete scan")
			}
		})
	}
}

// The same for a project's very first scan: it must not become the starting point.
func TestAFirstScanWhoseSavedStateIsLostDoesNotBecomeTheStartingPoint(t *testing.T) {
	h := newHarness(t)
	p, _ := recoveryFixtures(t, h)
	id := h.queue(p.ID)
	if !h.killAt(h.claim(), "Probing HTTP") {
		t.Fatal("the scan never reached the HTTP probe")
	}
	h.exec("DELETE FROM scan_snapshots WHERE scan_id = $1", id)
	h.exec("UPDATE scans SET snapshot_rows = 3 WHERE id = $1", id) // a project that was not empty
	h.requeue(id)
	s := h.complete(h.claim())
	if s.State != "FAILED" || h.text("SELECT baseline_done::text FROM projects WHERE id = $1", p.ID) != "false" {
		t.Errorf("first scan with lost saved state: %s, baseline done %s", s.State, h.text("SELECT baseline_done::text FROM projects WHERE id = $1", p.ID))
	}
	if next := h.scan(p.ID); next.State != "COMPLETED" || !next.IsBaseline {
		t.Errorf("next scan: %s baseline=%v", next.State, next.IsBaseline)
	}
}

// When the state before a scan cannot be saved (the database refuses the write), the scan does not
// start: it fails before it has changed anything.
func TestAScanThatCannotSaveTheStateBeforeItDoesNotStart(t *testing.T) {
	h := newHarness(t)
	p, change := recoveryProject(t, h)
	change()
	if _, err := h.owner().Exec(context.Background(), "ALTER TABLE scan_snapshots ADD CONSTRAINT refuse_all CHECK (false) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	before := h.state(p.ID)
	id := h.queue(p.ID)
	s := h.complete(h.claim())
	if s.State != "FAILED" || !strings.Contains(s.Error, "could not be saved") {
		t.Errorf("scan: %s %q %s", s.State, s.Error, s.Stats)
	}
	if got := withoutEvents(h.state(p.ID)); got != withoutEvents(before) {
		t.Errorf("a scan that could not save the state before it changed the inventory:\n%s", diff(withoutEvents(before), got))
	}
	if h.text("SELECT baseline_done::text || ' ' || recovery FROM projects p, scans s WHERE p.id = $1 AND s.id = $2", p.ID, id) != "true " {
		t.Error("nothing was changed, so the project keeps its starting point and the scan has no recovery status")
	}
}

// A worker that dies after claiming a scan and before the scan has written anything leaves a second
// attempt without saved state. Nothing was changed, so that attempt is an ordinary first run.
func TestASecondAttemptAfterAnAttemptThatWroteNothingIsAnOrdinaryRun(t *testing.T) {
	want := uninterrupted(t, true)
	h := newHarness(t)
	p, change := recoveryProject(t, h)
	change()
	id := h.queue(p.ID)
	h.claim()
	h.requeue(id)
	again := h.claim()
	if again.Attempt != 2 {
		t.Fatalf("attempt %d", again.Attempt)
	}
	s := h.complete(again)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s", s.State, s.Stats)
	}
	if got := h.picture(p.ID, id); got != want {
		t.Errorf("differs from an uninterrupted scan:\n%s", diff(want, got))
	}
}

// An alert that a person closed stays closed when the scan that raised it starts again. The scan
// reports the same change again (the event is written anew), and the decision — who, when, why —
// goes with it.
func TestAnAlertClosedBeforeARestartStaysClosed(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p, change := recoveryProject(t, h)
	change()
	id := h.queue(p.ID)
	if !h.killAt(h.claim(), "Taking screenshots") {
		t.Fatal("the scan never reached the screenshots")
	}
	user := uuid.Must(uuid.NewV7())
	h.exec("INSERT INTO users (id, email, display_name, password_hash, role) VALUES ($1, 'analyst@example.com', 'Analyst', 'x', 'operator')", user)
	// One alert on a host that existed before the scan, one on a host the interrupted run found.
	closeAlert := func(typ, host, reason string) {
		t.Helper()
		tag, err := h.pool.Exec(ctx, `INSERT INTO alert_closures (event_id, closed_by, closed_at, reason)
			SELECT e.id, $4, '2026-12-01 10:00:00+00', $5 FROM events e JOIN assets a ON a.id = e.asset_id
			WHERE e.scan_id = $1 AND e.type = $2 AND a.value = $3`, id, typ, host, user, reason)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("closing %s on %s: %d rows, %v", typ, host, tag.RowsAffected(), err)
		}
	}
	closeAlert("PORT_OPENED", "web.corp.test", "planned change")
	closeAlert("ASSET_DISCOVERED", "new.corp.test", "our new site")
	h.requeue(id)
	s := h.complete(h.claim())
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s", s.State, s.Stats)
	}
	got := h.text(`SELECT COALESCE(string_agg(e.type || ' ' || a.value || ' by=' || COALESCE(u.email, '-') || ' at=' || to_char(c.closed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' ' || c.reason, E'\n' ORDER BY e.type), '')
		FROM alert_closures c JOIN events e ON e.id = c.event_id JOIN assets a ON a.id = e.asset_id LEFT JOIN users u ON u.id = c.closed_by
		WHERE e.scan_id = $1`, id)
	want := "ASSET_DISCOVERED new.corp.test by=analyst@example.com at=2026-12-01 10:00 our new site\n" +
		"PORT_OPENED web.corp.test by=analyst@example.com at=2026-12-01 10:00 planned change"
	if got != want {
		t.Errorf("closures after the restart:\n%s\nwant:\n%s", got, want)
	}
	if n := h.one("SELECT count(*) FROM events WHERE scan_id = $1 AND type IN ('PORT_OPENED', 'ASSET_DISCOVERED')", id); n != 2 {
		t.Errorf("%d events of the two closed kinds, want 2 (no duplicate left behind)", n)
	}
	if !strings.Contains(string(s.Stats), `"closures_carried": 2`) {
		t.Errorf("the statistics do not say that two decisions were carried over: %s", s.Stats)
	}
}

// A person's triage of a finding that the interrupted run had opened goes with the finding when
// the scan starts again and opens it anew.
func TestTriageOfAFindingOpenedByAnInterruptedRunIsCarriedOver(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p, change := recoveryProject(t, h)
	var web uuid.UUID
	if err := h.pool.QueryRow(ctx, "SELECT id FROM assets WHERE project_id = $1 AND value = 'web.corp.test'", p.ID).Scan(&web); err != nil {
		t.Fatal(err)
	}
	change()
	id := h.queue(p.ID)
	if !h.killAt(h.claim(), "Taking screenshots") {
		t.Fatal("the scan never reached the screenshots")
	}
	const open = "INSERT INTO vulnerabilities (id, project_id, asset_id, template_id, matcher, matched_at, endpoint, name, severity, first_scan_id, last_scan_id) " +
		"VALUES ($1, $2, $3, 'new-finding', '', 'http://web.corp.test/x', 'http://web.corp.test', 'New finding', 'high', $4, $4)"
	h.exec(open, uuid.Must(uuid.NewV7()), p.ID, web, id)
	h.exec("UPDATE vulnerabilities SET triage = 'false_positive', triage_note = 'test page', triage_at = '2026-12-01 10:00:00+00' WHERE template_id = 'new-finding'")
	if restored, err := scansnap.Prepare(ctx, h.pool, id, p.ID, 2); err != nil || !restored {
		t.Fatalf("restore: restored=%v err=%v", restored, err)
	}
	if n := h.one("SELECT count(*) FROM vulnerabilities WHERE template_id = 'new-finding'"); n != 0 {
		t.Fatal("the finding of the interrupted run is still there")
	}
	h.exec(open, uuid.Must(uuid.NewV7()), p.ID, web, id) // the run that follows finds it again
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	carried, err := scansnap.Reattach(ctx, tx, id, p.ID)
	if err != nil || tx.Commit(ctx) != nil {
		t.Fatalf("reattach: %v", err)
	}
	if got := h.text("SELECT triage || ' ' || triage_note || ' ' || to_char(triage_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') FROM vulnerabilities WHERE template_id = 'new-finding'"); got != "false_positive test page 2026-12-01 10:00" || carried.Triage != 1 {
		t.Errorf("triage after the restart: %q (carried %+v)", got, carried)
	}
}

// The saved state is there, and the database refuses to put it back. The run ends without having
// written anything; storing its result tries again and reports the error, which leaves the scan to
// be tried again; when the database works again the project is put back to the state before the
// scan and the scan is stored as failed, with an alert that says so.
func TestAScanThatCannotPutTheSavedStateBackChangesNothingAndIsRetried(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p, change := recoveryProject(t, h)
	start := h.state(p.ID)
	change()
	id := h.queue(p.ID)
	if !h.killAt(h.claim(), "Probing HTTP") {
		t.Fatal("the scan never reached the HTTP probe")
	}
	owner := h.owner()
	if _, err := owner.Exec(ctx, "ALTER TABLE host_profiles ADD CONSTRAINT refuse_all CHECK (false) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	interrupted := h.state(p.ID)
	h.requeue(id)
	scan := h.claim()
	out := h.runner.Run(ctx, scan)
	if out.State != "FAILED" || !strings.Contains(out.Error, "could not be put back") {
		t.Fatalf("run: %s %q", out.State, out.Error)
	}
	if got := withoutEvents(h.state(p.ID)); got != withoutEvents(interrupted) {
		t.Errorf("the run wrote to the inventory although it could not go back to the state before the scan:\n%s", diff(withoutEvents(interrupted), got))
	}
	if owned, err := h.runner.Finalize(ctx, scan, "test-worker", out); err == nil {
		t.Fatalf("storing the result succeeded (owned=%v) while the state could still not be put back", owned)
	}
	if got := h.text("SELECT state FROM scans WHERE id = $1", id); got != "RUNNING" {
		t.Fatalf("the scan is %s; it must stay with its worker until its result can be stored", got)
	}
	if _, err := owner.Exec(ctx, "ALTER TABLE host_profiles DROP CONSTRAINT refuse_all"); err != nil {
		t.Fatal(err)
	}
	if owned, err := h.runner.Finalize(ctx, scan, "test-worker", out); err != nil || !owned {
		t.Fatalf("finalize: owned=%v err=%v", owned, err)
	}
	if got := h.text("SELECT state || ' ' || recovery FROM scans WHERE id = $1", id); got != "FAILED " {
		t.Errorf("scan: %q", got)
	}
	if got := withoutEvents(h.state(p.ID)); got != withoutEvents(start) {
		t.Errorf("the project is not in the state before the scan:\n%s", diff(withoutEvents(start), got))
	}
	if got := h.text("SELECT COALESCE(string_agg(type, ','), '') FROM events WHERE scan_id = $1", id); got != "SCAN_FAILED" {
		t.Errorf("events of the scan: %q", got)
	}
	if h.text("SELECT baseline_done::text FROM projects WHERE id = $1", p.ID) != "true" || h.one("SELECT count(*) FROM scan_snapshots") != 0 {
		t.Error("the project keeps its starting point, and no saved rows stay behind")
	}
}
