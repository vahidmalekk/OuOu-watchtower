package discovery_test

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/watchtower-easm/watchtower/internal/discovery"
	"github.com/watchtower-easm/watchtower/internal/scansnap"
	"github.com/watchtower-easm/watchtower/internal/scheduler"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// These tests come from the second reading of the recovery code (17 December 2026), after the
// first set of fixes. Each failed before the change it belongs to.

// A run that has lost its scan must not be able to end, release or renew the run that took the
// scan over, even when both runs are in the same worker (a worker with two slots claims its own
// scan again after its lease expired). Owning a scan means: this worker, this attempt.
func TestARunThatLostItsScanCannotEndTheRunThatTookItOver(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p, change := recoveryProject(t, h)
	change()
	id := h.queue(p.ID)
	first := h.claim()
	if !h.killAt(first, "Probing HTTP") {
		t.Fatal("the scan never reached the HTTP probe")
	}
	h.requeue(id) // its lease expired
	second := h.claim()
	if second.ID != id || second.Attempt != 2 {
		t.Fatalf("second claim: %s attempt %d", second.ID, second.Attempt)
	}
	// The first run now tries everything a run does with its scan.
	if _, err := h.q.RenewScanLease(ctx, db.RenewScanLeaseParams{LeaseSeconds: 60, ID: id, WorkerID: "test-worker", Attempt: first.Attempt}); err == nil {
		t.Error("the run that lost the scan renewed the lease of the run that took it over")
	}
	for _, out := range []discovery.Outcome{{State: discovery.StateReleased}, {State: "COMPLETED", Stats: map[string]any{}}, {State: "FAILED", Error: "x"}} {
		owned, err := h.runner.Finalize(ctx, first, "test-worker", out)
		if err != nil || owned {
			t.Errorf("the run that lost the scan stored the outcome %q: owned=%v err=%v", out.State, owned, err)
		}
	}
	if got := h.text("SELECT state || ' attempt ' || attempt FROM scans WHERE id = $1", id); got != "RUNNING attempt 2" {
		t.Fatalf("the scan is %q; it belongs to the second run", got)
	}
	// And the second run is unharmed.
	if s := h.complete(second); s.State != "COMPLETED" {
		t.Errorf("second run: %s %s", s.State, s.Stats)
	}
}

// While a run saves or restores the state before its scan, the worker goes on renewing the scan's
// lease. Saving the state of a large project takes seconds; a renewal that had to wait for it would
// time out, and after a while the worker would give the scan up and start over, for ever.
func TestTheLeaseCanBeRenewedWhileTheStateIsBeingSaved(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p, _ := recoveryProject(t, h)
	id := h.queue(p.ID)
	scan := h.claim()
	// Make the save wait: someone holds the table it writes to.
	owner := h.owner()
	if _, err := owner.Exec(ctx, "BEGIN; LOCK TABLE scan_snapshots IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := scansnap.Prepare(ctx, h.pool, id, p.ID)
		done <- err
	}()
	// Wait until the save is really waiting for the table.
	deadline := time.Now().Add(10 * time.Second)
	for h.one("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query ILIKE '%scan_snapshots%' AND pid <> pg_backend_pid()") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the save never started waiting")
		}
		time.Sleep(50 * time.Millisecond)
	}
	renew, cancel := context.WithTimeout(ctx, 3*time.Second)
	_, err := h.q.RenewScanLease(renew, db.RenewScanLeaseParams{LeaseSeconds: 60, ID: id, WorkerID: "test-worker", Attempt: scan.Attempt})
	cancel()
	if err != nil {
		t.Errorf("the lease could not be renewed while the state was being saved: %v", err)
	}
	if _, err := owner.Exec(ctx, "COMMIT"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("save: %v", err)
	}
}

// The scheduler gives a scan up and cannot put the project back (the database refuses). The scan
// must not be left failed with a half-changed project that still counts as a trusted starting
// point: nobody would ever look at it again.
func TestAScanGivenUpWhoseStateCannotBePutBackIsMarkedLost(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p, change := recoveryProject(t, h)
	change()
	id := h.queue(p.ID)
	if !h.killAt(h.claim(), "Probing HTTP") {
		t.Fatal("the scan never reached the HTTP probe")
	}
	h.exec("UPDATE scans SET attempt = max_attempts, lease_expires_at = now() - interval '1 minute' WHERE id = $1", id)
	if _, err := h.owner().Exec(ctx, "ALTER TABLE host_profiles ADD CONSTRAINT refuse_all CHECK (false) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	sched := &scheduler.Scheduler{Pool: h.pool, Log: slog.New(slog.NewJSONHandler(io.Discard, nil)), Interval: time.Minute, ScanTimeout: time.Hour, MaxAttempts: 3}
	if err := sched.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if got := h.text("SELECT state || ' ' || recovery FROM scans WHERE id = $1", id); got != "FAILED lost" {
		t.Errorf("scan: %q, want FAILED lost", got)
	}
	if h.text("SELECT baseline_done::text FROM projects WHERE id = $1", p.ID) != "false" {
		t.Error("the project still counts as having a trusted starting point")
	}
	if got := h.text("SELECT COALESCE(string_agg(summary, '; '), '') FROM events WHERE scan_id = $1 AND type = 'SCAN_FAILED'", id); !strings.Contains(got, "new starting point") {
		t.Errorf("the alert about the failed scan: %q", got)
	}
	if n := h.one("SELECT count(*) FROM scan_snapshots"); n != 0 {
		t.Errorf("%d saved rows left for a scan that will never run again", n)
	}
}

// A cancel pressed while the scan's worker was already gone: the scan is put back into the queue by
// the scheduler. It must not run again in full; it ends as cancelled, and the project is put back
// to the state before it.
func TestACancelRequestSurvivesTheLossOfTheWorker(t *testing.T) {
	h := newHarness(t)
	p, change := recoveryProject(t, h)
	before := h.state(p.ID)
	change()
	id := h.queue(p.ID)
	if !h.killAt(h.claim(), "Probing HTTP") {
		t.Fatal("the scan never reached the HTTP probe")
	}
	if n, err := h.q.RequestScanCancel(context.Background(), id); err != nil || n != 1 {
		t.Fatalf("cancel request: %d %v", n, err)
	}
	h.requeue(id)
	s := h.complete(h.claim())
	if s.State != "CANCELLED" {
		t.Fatalf("the scan ran again although its cancellation had been asked for: %s %s", s.State, s.Stats)
	}
	if got := h.state(p.ID); got != before {
		t.Errorf("the project is not in the state before the cancelled scan:\n%s", diff(before, got))
	}
	if n := h.one("SELECT count(*) FROM scan_snapshots") + h.one("SELECT count(*) FROM notification_deliveries WHERE scan_id = $1", id); n != 0 {
		t.Errorf("saved rows or messages left behind: %d", n)
	}
}

// A scan that was handed back by the version before saved states existed has stored results and
// has no saved state, and its attempt number was set back to 0 by the hand-back. Its next run is
// "attempt 1" and must still notice that it cannot vouch for the project's state.
func TestAHandedBackScanFromBeforeTheUpgradeIsNotTakenForAFirstRun(t *testing.T) {
	h := newHarness(t)
	p, change := recoveryProject(t, h)
	change()
	id := h.queue(p.ID)
	if !h.killAt(h.claim(), "Probing HTTP") {
		t.Fatal("the scan never reached the HTTP probe")
	}
	h.exec("WITH gone AS (DELETE FROM scan_snapshots WHERE scan_id = $1) UPDATE scans SET snapshot_at = NULL, snapshot_rows = NULL WHERE id = $1", id)
	h.exec("UPDATE scans SET state = 'QUEUED', worker_id = NULL, lease_expires_at = NULL, attempt = 0 WHERE id = $1", id)
	again := h.claim()
	if again.Attempt != 1 {
		t.Fatalf("attempt %d", again.Attempt)
	}
	if s := h.complete(again); s.State != "FAILED" || h.text("SELECT recovery FROM scans WHERE id = $1", id) != "lost" {
		t.Errorf("scan: %s, recovery %q", s.State, h.text("SELECT recovery FROM scans WHERE id = $1", id))
	}
}
