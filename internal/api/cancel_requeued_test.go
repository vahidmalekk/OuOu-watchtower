package api_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/watchtower-easm/watchtower/internal/scansnap"
)

// A scan whose worker was lost waits in the queue to run again. It has started once: the project
// holds what that run stored, and the state before the scan is saved. Cancelling it then must not
// leave the project half-changed with nothing reported, must not leave the saved state behind, and
// must not say that the scan never started. (Independent review of 17 December 2026, blocker 2.)
func TestCancellingAScanThatWaitsToRunAgainPutsTheProjectBack(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	text := func(sql string, args ...any) string {
		t.Helper()
		var s string
		if err := e.pool.QueryRow(ctx, sql, args...).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	pid := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Cancel", "targets": []map[string]any{{"value": "cancel.example"}}}).json(t)["id"].(string)
	project := uuid.MustParse(pid)
	exec("UPDATE scans SET state = 'COMPLETED', finished_at = now() WHERE project_id = $1 AND state IN ('QUEUED', 'RUNNING')", pid)
	old := uuid.Must(uuid.NewV7())
	exec("INSERT INTO assets (id, project_id, type, value, scope_status) VALUES ($1, $2, 'subdomain', 'www.cancel.example', 'in_scope')", old, pid)

	// A scan is claimed and saves the state before it.
	scan := uuid.Must(uuid.NewV7())
	exec(`INSERT INTO scans (id, project_id, trigger, state, is_baseline, timeout_seconds, max_attempts, attempt, started_at, worker_id, lease_expires_at)
		VALUES ($1, $2, 'manual', 'RUNNING', false, 120, 3, 1, now(), 'worker-1', now() + interval '1 minute')`, scan, pid)
	if _, err := scansnap.Prepare(ctx, e.pool, scan, project, 1); err != nil {
		t.Fatal(err)
	}
	// It stores some results: a new host, a missed check on an old one, an event.
	exec("INSERT INTO assets (id, project_id, type, value, scope_status, first_scan_id) VALUES ($1, $2, 'subdomain', 'new.cancel.example', 'in_scope', $3)", uuid.Must(uuid.NewV7()), pid, scan)
	exec("UPDATE assets SET missed_checks = 1 WHERE id = $1", old)
	exec(`INSERT INTO events (id, project_id, type, severity, asset_id, scan_id, summary, dedup_key) VALUES ($1, $2, 'ASSET_DISCOVERED', 'medium', NULL, $3, 'New subdomain new.cancel.example', 'k1')`, uuid.Must(uuid.NewV7()), pid, scan)
	// Its worker is lost, and the scheduler puts it back into the queue.
	exec("UPDATE scans SET state = 'QUEUED', worker_id = NULL, lease_expires_at = NULL, current_step = '' WHERE id = $1", scan)

	admin.want(202, "POST", "/api/v1/scans/"+scan.String()+"/cancel", nil)

	if got := text("SELECT state FROM scans WHERE id = $1", scan); got != "CANCELLED" {
		t.Fatalf("state %s", got)
	}
	if msg := text("SELECT error FROM scans WHERE id = $1", scan); strings.Contains(msg, "before it started") || !strings.Contains(msg, "state before") {
		t.Errorf("the scan had started; its message says: %q", msg)
	}
	if n := text("SELECT count(*)::text FROM scan_snapshots WHERE scan_id = $1", scan); n != "0" {
		t.Errorf("%s saved rows left behind", n)
	}
	if n := text("SELECT count(*)::text FROM assets WHERE project_id = $1 AND value = 'new.cancel.example'", pid); n != "0" {
		t.Error("the host stored by the interrupted run is still in the inventory, and nothing ever reported it")
	}
	if n := text("SELECT missed_checks::text FROM assets WHERE id = $1", old); n != "0" {
		t.Errorf("missed checks of a host that was there before: %s, want 0 as before the scan", n)
	}
	if n := text("SELECT count(*)::text FROM events WHERE scan_id = $1", scan); n != "0" {
		t.Errorf("%s events of the cancelled scan left", n)
	}

	// A scan that never started is cancelled as before.
	fresh := uuid.Must(uuid.NewV7())
	exec(`INSERT INTO scans (id, project_id, trigger, state, is_baseline, timeout_seconds, max_attempts) VALUES ($1, $2, 'manual', 'QUEUED', false, 120, 3)`, fresh, pid)
	admin.want(202, "POST", "/api/v1/scans/"+fresh.String()+"/cancel", nil)
	if msg := text("SELECT state || ': ' || error FROM scans WHERE id = $1", fresh); msg != "CANCELLED: Cancelled before it started." {
		t.Errorf("a scan that never started: %q", msg)
	}
	admin.want(409, "POST", "/api/v1/scans/"+fresh.String()+"/cancel", nil)
}
