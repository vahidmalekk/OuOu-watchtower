package worker

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/watchtower-easm/watchtower/internal/config"
	"github.com/watchtower-easm/watchtower/internal/ai"
	"github.com/watchtower-easm/watchtower/internal/scansnap"
	"github.com/watchtower-easm/watchtower/internal/scheduler"
	"github.com/watchtower-easm/watchtower/internal/secretbox"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/testdb"
	"github.com/watchtower-easm/watchtower/internal/tools"
)

type env struct {
	t    *testing.T
	pool *pgxpool.Pool
	q    *db.Queries
	bin  string
	box  *secretbox.Box
	cfg  config.Config
	logs *syncBuf
	// aiClient, when set, replaces the workers' HTTP client for AI providers.
	aiClient func(ai.Descriptor, time.Duration) *http.Client
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func newEnv(t *testing.T) *env {
	pool := testdb.New(t)
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	bin := testdb.FakeTools(t)
	cfg.Worker.BinDir = bin
	cfg.Worker.CrtshURL = testdb.FakeCrtsh(t, bin)
	cfg.Worker.WaybackURL = testdb.FakeWayback(t, bin)
	cfg.Worker.ScreenshotURL = testdb.FakeScreenshots(t, bin)
	cfg.Worker.PollInterval = 150 * time.Millisecond
	cfg.Worker.HeartbeatInterval = 300 * time.Millisecond
	cfg.Worker.LeaseDuration = 3 * time.Second
	cfg.Worker.ShutdownTimeout = 15 * time.Second
	cfg.Worker.ToolTimeout = 30 * time.Second
	cfg.Worker.MaxConcurrentScans = 2
	cfg.Notify.AllowHTTP = true
	cfg.Notify.AllowCIDRs = "127.0.0.0/8"
	cfg.Notify.Timeout = 3 * time.Second
	box, _ := secretbox.New(bytes.Repeat([]byte{5}, 32))
	testdb.Put(t, bin, "subfinder.jsonl", `{"host":"www.w.test","input":"w.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, bin, "records.jsonl", `{"host":"w.test","a":["192.0.2.1"],"status_code":"NOERROR"}`+"\n"+`{"host":"www.w.test","a":["192.0.2.2"],"status_code":"NOERROR"}`+"\n")
	return &env{t: t, pool: pool, q: db.New(pool), bin: bin, box: box, cfg: cfg, logs: &syncBuf{}}
}

// start runs a worker until the returned stop function is called (which waits for it to exit).
func (e *env) start() (w *Worker, stop func()) {
	e.t.Helper()
	w, err := New(e.cfg, e.pool, e.box, slog.New(slog.NewJSONHandler(e.logs, nil)), "test")
	if err != nil {
		e.t.Fatal(err)
	}
	if e.aiClient != nil {
		w.aiClient = e.aiClient
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := w.Run(ctx); err != nil {
			e.t.Errorf("worker: %v", err)
		}
	}()
	var once sync.Once
	stop = func() { once.Do(func() { cancel(); <-done }) }
	e.t.Cleanup(stop)
	return w, stop
}

func (e *env) project(name string) uuid.UUID {
	e.t.Helper()
	ctx := context.Background()
	p, err := e.q.CreateProject(ctx, db.CreateProjectParams{ID: uuid.Must(uuid.NewV7()), Name: name, Slug: name, Tags: []string{}, Timezone: "UTC",
		MaxIntrusiveness: 1, InactiveAfterMisses: 3})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.q.InsertTarget(ctx, db.InsertTargetParams{ID: uuid.Must(uuid.NewV7()), ProjectID: p.ID, Type: "root_domain", Value: "w.test", IncludeSubdomains: true}); err != nil {
		e.t.Fatal(err)
	}
	return p.ID
}

func (e *env) queue(projectID uuid.UUID) uuid.UUID {
	e.t.Helper()
	s, err := e.q.CreateScan(context.Background(), db.CreateScanParams{ID: uuid.Must(uuid.NewV7()), ProjectID: projectID, Trigger: "manual",
		IsBaseline: true, TimeoutSeconds: 120, MaxAttempts: 2})
	if err != nil {
		e.t.Fatalf("queue scan: %v", err)
	}
	return s.ID
}

func (e *env) waitState(id uuid.UUID, timeout time.Duration, states ...string) db.GetScanRow {
	e.t.Helper()
	deadline := time.Now().Add(timeout)
	var last db.GetScanRow
	for time.Now().Before(deadline) {
		s, err := e.q.GetScan(context.Background(), id)
		if err == nil {
			last = s
			for _, st := range states {
				if s.State == st {
					return s
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	e.t.Fatalf("scan %s did not reach %v within %v; last state %s (%s)\nlogs: %s", id, states, timeout, last.State, last.Error, e.logs.String())
	return last
}

func (e *env) waitRunningTool(id uuid.UUID, tool string) {
	e.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		e.pool.QueryRow(context.Background(), `SELECT count(*) FROM tool_executions WHERE scan_id=$1 AND tool_id=$2 AND state='RUNNING'`, id, tool).Scan(&n)
		if n > 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	e.t.Fatalf("tool %s never started for scan %s", tool, id)
}

func TestWorkerRunsCancelsAndHandsBack(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	w1, stop1 := e.start()
	pid := e.project("one")

	// A queued scan is picked up and completed; the worker registers itself and what it has installed.
	s := e.waitState(e.queue(pid), 30*time.Second, "COMPLETED", "PARTIALLY_COMPLETED", "FAILED")
	if s.State != "COMPLETED" || s.Attempt != 1 {
		t.Fatalf("first scan: %s attempt=%d %s", s.State, s.Attempt, s.Error)
	}
	workers, _ := e.q.ListWorkers(ctx)
	status, _ := e.q.ListToolStatus(ctx)
	if len(workers) != 1 || workers[0].ID != w1.ID || workers[0].SlotsTotal != 2 || len(status) != len(tools.Registry()) {
		t.Fatalf("worker registration: %+v, %d tool status rows", workers, len(status))
	}
	for _, st := range status {
		if !st.Installed || st.Version == "" {
			t.Errorf("tool status: %+v", st)
		}
	}

	// Overlap prevention: a second scan for the same project is refused while one is active.
	testdb.Put(t, e.bin, "dnsx.sleep", "1")
	running := e.queue(pid)
	if _, err := e.q.CreateScan(ctx, db.CreateScanParams{ID: uuid.Must(uuid.NewV7()), ProjectID: pid, Trigger: "schedule", TimeoutSeconds: 60, MaxAttempts: 2}); err == nil {
		t.Fatal("a second active scan for the same project was accepted")
	}

	// Cancellation reaches the running subprocess.
	e.waitRunningTool(running, "dnsx")
	if n, err := e.q.RequestScanCancel(ctx, running); err != nil || n != 1 {
		t.Fatalf("request cancel: %d %v", n, err)
	}
	start := time.Now()
	s = e.waitState(running, 20*time.Second, "CANCELLED")
	if time.Since(start) > 12*time.Second {
		t.Errorf("cancellation took %v", time.Since(start))
	}
	var open int
	e.pool.QueryRow(ctx, `SELECT count(*) FROM tool_executions WHERE scan_id=$1 AND state IN ('PENDING','RUNNING')`, running).Scan(&open)
	if open != 0 {
		t.Errorf("%d tool executions left open after cancel", open)
	}
	if n, _ := e.q.RequestScanCancel(ctx, running); n != 0 {
		t.Error("a finished scan accepted a cancel request")
	}

	// A queued scan is cancelled immediately, without ever running.
	other := e.project("two")
	stop1()
	queued := e.queue(other)
	if ok, err := scansnap.CancelQueued(ctx, e.pool, queued); !ok || err != nil {
		t.Fatal("queued scan not cancelled")
	}
	if s := e.waitState(queued, time.Second, "CANCELLED"); s.StartedAt != nil {
		t.Error("a cancelled queued scan must never have started")
	}

	// Graceful shutdown: the running scan is handed back without consuming an attempt…
	_, stop2 := e.start()
	interrupted := e.queue(pid)
	e.waitRunningTool(interrupted, "dnsx")
	stop2()
	s = e.waitState(interrupted, 2*time.Second, "QUEUED")
	if s.Attempt != 0 || s.WorkerID != nil {
		t.Errorf("handed-back scan: attempt=%d worker=%v", s.Attempt, s.WorkerID)
	}
	// …and another worker completes it.
	testdb.Put(t, e.bin, "dnsx.sleep", "")
	e.start()
	if s = e.waitState(interrupted, 30*time.Second, "COMPLETED", "FAILED", "PARTIALLY_COMPLETED"); s.State != "COMPLETED" || s.Attempt != 1 {
		t.Errorf("recovered scan: %s attempt=%d %s", s.State, s.Attempt, s.Error)
	}
}

func TestCrashRecoveryAndScheduling(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sched := &scheduler.Scheduler{Pool: e.pool, Log: slog.New(slog.NewJSONHandler(io.Discard, nil)), Interval: time.Second, ScanTimeout: time.Minute, MaxAttempts: 2}
	pid := e.project("crash")

	// A worker died mid-scan: its lease expired. First time → requeued; attempts used up → failed.
	lost := e.queue(pid)
	if _, err := e.pool.Exec(ctx, `UPDATE scans SET state='RUNNING', worker_id='dead-worker', attempt=1, lease_expires_at=now()-interval '1 minute' WHERE id=$1`, lost); err != nil {
		t.Fatal(err)
	}
	if err := sched.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if s := e.waitState(lost, time.Second, "QUEUED"); s.WorkerID != nil {
		t.Errorf("requeued scan still has a worker: %v", s.WorkerID)
	}
	e.pool.Exec(ctx, `UPDATE scans SET state='RUNNING', worker_id='dead-worker', attempt=2, lease_expires_at=now()-interval '1 minute' WHERE id=$1`, lost)
	sched.Tick(ctx)
	if s := e.waitState(lost, time.Second, "FAILED"); !strings.Contains(s.Error, "stopped responding") {
		t.Errorf("failed scan error: %q", s.Error)
	}
	// A live lease is left alone.
	live := e.queue(pid)
	e.pool.Exec(ctx, `UPDATE scans SET state='RUNNING', worker_id='busy-worker', attempt=1, lease_expires_at=now()+interval '1 minute' WHERE id=$1`, live)
	sched.Tick(ctx)
	e.waitState(live, time.Second, "RUNNING")
	e.pool.Exec(ctx, `UPDATE scans SET state='COMPLETED', finished_at=now() WHERE id=$1`, live)

	// Scheduling: a due project gets exactly one scan, its next run moves forward, and while that
	// scan is active no second one is stacked behind it — even with several schedulers ticking at once.
	interval := int32(3600)
	past := time.Now().Add(-10 * time.Hour) // many intervals were missed while the system was down
	due, err := e.q.CreateProject(ctx, db.CreateProjectParams{ID: uuid.Must(uuid.NewV7()), Name: "due", Slug: "due", Tags: []string{}, Timezone: "UTC",
		MaxIntrusiveness: 1, InactiveAfterMisses: 3, ScanIntervalSeconds: &interval, NextScanAt: &past})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); sched.Tick(ctx) }()
	}
	wg.Wait()
	var n int
	e.pool.QueryRow(ctx, `SELECT count(*) FROM scans WHERE project_id=$1`, due.ID).Scan(&n)
	p, _ := e.q.GetProject(ctx, due.ID)
	if n != 1 || p.NextScanAt == nil || time.Until(*p.NextScanAt) < 59*time.Minute || time.Until(*p.NextScanAt) > 61*time.Minute {
		t.Fatalf("scheduled scans=%d next=%v (missed runs must collapse into one; next run is one interval from now)", n, p.NextScanAt)
	}
	e.pool.Exec(ctx, `UPDATE projects SET next_scan_at = now() - interval '1 second' WHERE id=$1`, due.ID)
	sched.Tick(ctx)
	e.pool.QueryRow(ctx, `SELECT count(*) FROM scans WHERE project_id=$1`, due.ID).Scan(&n)
	if n != 1 {
		t.Errorf("a scan was stacked behind an active one: %d scans", n)
	}
	// Paused projects and manual-only projects are never scheduled.
	e.pool.Exec(ctx, `UPDATE scans SET state='COMPLETED', finished_at=now() WHERE project_id=$1`, due.ID)
	e.pool.Exec(ctx, `UPDATE projects SET status='paused', next_scan_at = now() - interval '1 second' WHERE id=$1`, due.ID)
	sched.Tick(ctx)
	e.pool.QueryRow(ctx, `SELECT count(*) FROM scans WHERE project_id=$1`, due.ID).Scan(&n)
	if n != 1 {
		t.Errorf("a paused project was scheduled: %d scans", n)
	}
	if sched.LastTick().IsZero() || time.Since(sched.LastTick()) > 5*time.Second {
		t.Error("scheduler liveness timestamp not updated")
	}
}

func TestConcurrencyLimitsAndNoDoubleExecution(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.cfg.Worker.ClusterMaxRunningScans = 3
	e.cfg.Worker.MaxConcurrentScans = 2
	const scans = 12
	ids := make([]uuid.UUID, 0, scans)
	for i := 0; i < scans; i++ {
		ids = append(ids, e.queue(e.project("p"+string(rune('a'+i)))))
	}
	// Three worker processes (2 slots each = 6) compete; the cluster limit of 3 must still hold.
	var peak atomic.Int32
	stopSampling := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopSampling:
				return
			default:
				var n int32
				e.pool.QueryRow(ctx, `SELECT count(*) FROM scans WHERE state='RUNNING'`).Scan(&n)
				if n > peak.Load() {
					peak.Store(n)
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
	}()
	for i := 0; i < 3; i++ {
		e.start()
	}
	for _, id := range ids {
		if s := e.waitState(id, 90*time.Second, "COMPLETED", "FAILED", "PARTIALLY_COMPLETED"); s.State != "COMPLETED" || s.Attempt != 1 {
			t.Errorf("scan %s: %s attempt=%d (attempt != 1 means it was claimed more than once)", id, s.State, s.Attempt)
		}
	}
	close(stopSampling)
	if p := peak.Load(); p > 3 || p < 2 {
		t.Errorf("peak concurrently running scans = %d, want 2–3 (cluster limit 3)", p)
	}
	var dup int
	e.pool.QueryRow(ctx, `SELECT count(*) FROM (SELECT scan_id, tool_id, input FROM tool_executions GROUP BY 1,2,3 HAVING count(*) > 1) x`).Scan(&dup)
	if dup != 0 {
		t.Errorf("%d tool executions ran more than once", dup)
	}
}

func TestNotificationDeliveryRetriesAndNeverBlocksScans(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var hits atomic.Int32
	var lastBody atomic.Value
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		lastBody.Store(string(b))
		hits.Add(1)
		switch r.URL.Path {
		case "/flaky":
			if hits.Load() < 2 {
				w.WriteHeader(502)
				return
			}
		case "/gone":
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(200)
	}))
	defer sink.Close()
	channel := func(name, url string) uuid.UUID {
		id := uuid.Must(uuid.NewV7())
		sealed, _ := e.box.Seal([]byte(url), "channel:"+id.String())
		if _, err := e.q.CreateChannel(ctx, db.CreateChannelParams{ID: id, Kind: "mattermost", Name: name, Enabled: true, Config: []byte("{}"), Secret: sealed,
			EventTypes: []string{"SCAN_COMPLETED"}, MinSeverity: "info", VulnMinSeverity: "medium"}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	wait := func(id uuid.UUID, want string) db.NotificationDelivery {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		var d db.NotificationDelivery
		for time.Now().Before(deadline) {
			d, _ = e.q.GetDelivery(ctx, id)
			if d.State == want {
				return d
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("delivery %s: state %s (error %q), want %s", id, d.State, d.LastError, want)
		return d
	}
	e.start()

	// Success, end to end from a real scan: the scan's digest reaches the destination.
	okCh := channel("ok", sink.URL+"/hooks/ok")
	scan := e.waitState(e.queue(e.project("notify")), 30*time.Second, "COMPLETED", "FAILED", "PARTIALLY_COMPLETED")
	var did uuid.UUID
	if err := e.pool.QueryRow(ctx, `SELECT id FROM notification_deliveries WHERE scan_id=$1 AND channel_id=$2`, scan.ID, okCh).Scan(&did); err != nil {
		t.Fatalf("no delivery queued for the scan: %v", err)
	}
	d := wait(did, "DELIVERED")
	if d.Attempt != 1 || d.DeliveredAt == nil || *d.ResponseCode != 200 || !strings.Contains(lastBody.Load().(string), "WATCHTOWER | 1 change in notify") {
		t.Errorf("delivered: %+v body=%v", d, lastBody.Load())
	}

	// A destination that answers 502 is retried with back-off, not dropped.
	hits.Store(0)
	flaky := channel("flaky", sink.URL+"/flaky")
	td, _ := e.q.InsertTestDelivery(ctx, db.InsertTestDeliveryParams{ID: uuid.Must(uuid.NewV7()), ChannelID: flaky, Body: "retry me"})
	e.pool.Exec(ctx, `UPDATE notification_deliveries SET max_attempts = 3 WHERE id=$1`, td.ID)
	f := wait(td.ID, "FAILED")
	if f.Attempt != 1 || *f.ResponseCode != 502 || time.Until(f.NextAttemptAt) < 20*time.Second {
		t.Errorf("failed attempt must be scheduled for retry with back-off: %+v", f)
	}
	e.pool.Exec(ctx, `UPDATE notification_deliveries SET next_attempt_at = now() WHERE id=$1`, td.ID)
	if r := wait(td.ID, "DELIVERED"); r.Attempt != 2 {
		t.Errorf("retry: %+v", r)
	}

	// A permanent error (404) is not retried.
	gone := channel("gone", sink.URL+"/gone")
	gd, _ := e.q.InsertTestDelivery(ctx, db.InsertTestDeliveryParams{ID: uuid.Must(uuid.NewV7()), ChannelID: gone, Body: "x"})
	if g := wait(gd.ID, "DEAD"); g.Attempt != 1 || !strings.Contains(g.LastError, "HTTP 404") || strings.Contains(g.LastError, "/gone") {
		t.Errorf("dead delivery: %+v", g)
	}

	// A destination the policy forbids is refused and recorded, and scans keep working regardless.
	e.pool.Exec(ctx, `DELETE FROM notification_channels`)
	blocked := channel("blocked", "http://10.255.255.1/hooks/x")
	bd, _ := e.q.InsertTestDelivery(ctx, db.InsertTestDeliveryParams{ID: uuid.Must(uuid.NewV7()), ChannelID: blocked, Body: "x"})
	if b := wait(bd.ID, "DEAD"); !strings.Contains(b.LastError, "blocked by network policy") {
		t.Errorf("blocked destination: %+v", b)
	}
	if s := e.waitState(e.queue(e.project("after")), 30*time.Second, "COMPLETED", "FAILED", "PARTIALLY_COMPLETED"); s.State != "COMPLETED" {
		t.Errorf("a failing notification channel affected a scan: %s", s.State)
	}
	if strings.Contains(e.logs.String(), "/hooks/ok") || strings.Contains(e.logs.String(), "10.255.255.1/hooks") {
		t.Error("a webhook URL (a secret) appeared in the worker log")
	}
}

func TestWorkerFollowsSettingsChangedInTheUI(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.cfg.Worker.MaxConcurrentScans = 2
	e.cfg.Worker.ClusterMaxRunningScans = 4
	w, _ := e.start()
	slots := func() int32 {
		var n int32
		e.pool.QueryRow(ctx, `SELECT slots_total FROM workers WHERE id=$1`, w.ID).Scan(&n)
		return n
	}
	waitSlots := func(want int32) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if slots() == want {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("scan slots = %d, want %d\n%s", slots(), want, e.logs.String())
	}
	waitSlots(2) // from the configuration
	// An administrator allows one scan at a time: the running worker follows without a restart.
	if _, err := e.pool.Exec(ctx, `UPDATE worker_settings SET max_concurrent_scans = 1`); err != nil {
		t.Fatal(err)
	}
	waitSlots(1)
	if !strings.Contains(e.logs.String(), "worker limits changed") {
		t.Error("the change was not logged")
	}
	var peak atomic.Int32
	stopSampling := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopSampling:
				return
			default:
				var n int32
				e.pool.QueryRow(ctx, `SELECT count(*) FROM scans WHERE state='RUNNING'`).Scan(&n)
				if n > peak.Load() {
					peak.Store(n)
				}
				time.Sleep(15 * time.Millisecond)
			}
		}
	}()
	var ids []uuid.UUID
	for i := 0; i < 4; i++ {
		ids = append(ids, e.queue(e.project("s"+string(rune('a'+i)))))
	}
	for _, id := range ids {
		if s := e.waitState(id, 90*time.Second, "COMPLETED", "FAILED", "PARTIALLY_COMPLETED"); s.State != "COMPLETED" {
			t.Errorf("scan %s: %s", id, s.State)
		}
	}
	close(stopSampling)
	if p := peak.Load(); p != 1 {
		t.Errorf("peak concurrently running scans = %d, want 1", p)
	}
	// Emptied again: back to the configured value. A stored value outside its range is ignored.
	if _, err := e.pool.Exec(ctx, `UPDATE worker_settings SET max_concurrent_scans = NULL`); err != nil {
		t.Fatal(err)
	}
	waitSlots(2)
}

// A panic while a scan runs must not take the worker down with every other scan it runs. The scan
// fails with a clear message, the project is put back to the state before it, and the worker goes
// on with the next scan. (Re-check of 17 December 2026, report 04: W-06.)
func TestAPanicInAScanDoesNotStopTheWorker(t *testing.T) {
	e := newEnv(t)
	w, err := New(e.cfg, e.pool, e.box, slog.New(slog.NewJSONHandler(e.logs, nil)), "test")
	if err != nil {
		t.Fatal(err)
	}
	var panicked atomic.Bool
	w.runner.OnStep = func(step string) {
		if strings.HasPrefix(step, "Resolving") && panicked.CompareAndSwap(false, true) {
			panic("a bug in a step")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.Run(ctx) }()
	defer func() { cancel(); <-done }()

	p := e.project("panic")
	first := e.queue(p)
	s := e.waitState(first, 20*time.Second, "FAILED", "COMPLETED", "PARTIALLY_COMPLETED")
	if s.State != "FAILED" || !strings.Contains(s.Error, "internal error") {
		t.Fatalf("the scan that panicked: %s %q", s.State, s.Error)
	}
	var assets int
	if err := e.pool.QueryRow(ctx, "SELECT count(*) FROM assets WHERE project_id = $1 AND value = 'www.w.test'", p).Scan(&assets); err != nil || assets != 0 {
		t.Errorf("what the failed scan stored is still there (%d, %v): the project must be as before the scan", assets, err)
	}
	second := e.queue(p)
	if s := e.waitState(second, 20*time.Second, "FAILED", "COMPLETED", "PARTIALLY_COMPLETED"); s.State != "COMPLETED" {
		t.Errorf("the next scan in the same worker: %s %q", s.State, s.Error)
	}
	if !strings.Contains(e.logs.String(), "a bug in a step") {
		t.Error("the panic is not in the worker's log")
	}
}
