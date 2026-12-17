// Package worker runs scans and delivers notifications. Any number of worker processes can run
// against the same database: claims are transactional, and every running scan holds a lease that
// another worker takes over if this one dies.
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"log/slog"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/watchtower-easm/watchtower/internal/ai"
	"github.com/watchtower-easm/watchtower/internal/auth"
	"github.com/watchtower-easm/watchtower/internal/config"
	"github.com/watchtower-easm/watchtower/internal/discovery"
	"github.com/watchtower-easm/watchtower/internal/limits"
	"github.com/watchtower-easm/watchtower/internal/notify"
	"github.com/watchtower-easm/watchtower/internal/shots"
	"github.com/watchtower-easm/watchtower/internal/secretbox"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/tools"
)

// claimLockID serialises scan claims so the cluster-wide running limit cannot be overshot.
const claimLockID int64 = 0x7774636c61696d31

// Worker is one worker process.
type Worker struct {
	ID       string
	cfg      config.Config
	pool     *pgxpool.Pool
	q        *db.Queries
	box      *secretbox.Box
	log      *slog.Logger
	version  string
	// slots is how many scans this worker runs at once; limits holds the current effective limits.
	// Both follow the settings in the database (see refreshLimits).
	slots    atomic.Int32
	limits   atomic.Pointer[limits.Limits]
	cpus     float64
	memory   int64
	runner   *discovery.Runner
	notifyCf notify.Settings
	// aiClient builds the HTTP client for an AI provider; ai.Client outside tests.
	aiClient func(ai.Descriptor, time.Duration) *http.Client

	mu        sync.Mutex
	installed map[string]tools.Installation
	running   map[string]context.CancelCauseFunc
	updating  atomic.Bool
	active    atomic.Int32 // scans claimed and not yet finished
}

// memoryLimit returns the container memory limit, or total system memory when there is none.
func memoryLimit() int64 {
	if b, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && n > 0 {
			return n
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
				if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil {
					return kb * 1024
				}
			}
		}
	}
	return 0
}

// cpuLimit returns the CPU quota of the container (cgroup v2), or the number of usable CPUs.
func cpuLimit() float64 {
	if b, err := os.ReadFile("/sys/fs/cgroup/cpu.max"); err == nil {
		f := strings.Fields(string(b))
		if len(f) == 2 && f[0] != "max" {
			quota, e1 := strconv.ParseFloat(f[0], 64)
			period, e2 := strconv.ParseFloat(f[1], 64)
			if e1 == nil && e2 == nil && period > 0 {
				return quota / period
			}
		}
	}
	return float64(runtime.NumCPU())
}

// AutoSlots derives how many scans one worker runs at once. A scan is mostly I/O-bound but each
// one runs tool subprocesses that hold memory, so memory — not core count alone — is the limit:
// one slot per CPU (rounded up), and at least 384 MiB of memory per slot.
func AutoSlots(cpus float64, memory int64) int {
	byCPU := int(cpus + 0.99)
	if byCPU < 1 {
		byCPU = 1
	}
	if memory <= 0 {
		return byCPU
	}
	byMem := int(memory / (384 << 20))
	if byMem < 1 {
		byMem = 1
	}
	return min(byCPU, byMem, 16)
}

// New prepares a worker.
func New(cfg config.Config, pool *pgxpool.Pool, box *secretbox.Box, log *slog.Logger, version string) (*Worker, error) {
	host, _ := os.Hostname()
	suffix, err := auth.RandomHex(3)
	if err != nil {
		return nil, err
	}
	allow, err := notify.ParseAllow(cfg.Notify.AllowCIDRs)
	if err != nil {
		return nil, err
	}
	w := &Worker{ID: host + "-" + suffix, cfg: cfg, pool: pool, q: db.New(pool), box: box, version: version,
		cpus: cpuLimit(), memory: memoryLimit(), installed: map[string]tools.Installation{}, running: map[string]context.CancelCauseFunc{},
		notifyCf: notify.Settings{Policy: &notify.Policy{Allow: allow, AllowHTTP: cfg.Notify.AllowHTTP},
			TelegramAPIBase: cfg.Notify.TelegramAPIBase, Timeout: cfg.Notify.Timeout}}
	w.log = log.With("worker_id", w.ID)
	w.aiClient = ai.Client
	w.applyLimits(limits.FromConfig(cfg.Worker))
	w.runner = &discovery.Runner{Pool: pool, Q: w.q, Box: box, Log: w.log, Installed: w.installedSnapshot, WorkerID: w.ID,
		Cfg: discovery.Config{BinDir: cfg.Worker.BinDir, ToolTimeout: cfg.Worker.ToolTimeout,
			MaxToolsPerScan: cfg.Worker.MaxToolsPerScan, MaxHostsPerScan: cfg.Worker.MaxHostsPerScan,
			AllowInternalProbe: cfg.Worker.AllowInternalProbe, ToolDataDir: cfg.Worker.ToolDataDir, CrtshURL: cfg.Worker.CrtshURL, SubdomainCenterURL: cfg.Worker.SubdomainCenterURL, WaybackURL: cfg.Worker.WaybackURL, ScreenshotURL: cfg.Worker.ScreenshotURL}}
	w.runner.AIClient = func(d ai.Descriptor, timeout time.Duration) *http.Client { return w.aiClient(d, timeout) }
	w.runner.Limits = func() (int, int, time.Duration) {
		l := w.limits.Load()
		return l.MaxToolsPerScan, l.MaxHostsPerScan, l.ToolTimeout
	}
	return w, nil
}

// applyLimits makes l the limits this worker works within. It returns whether the number of scan
// slots changed.
func (w *Worker) applyLimits(l limits.Limits) bool {
	slots := l.MaxConcurrentScans
	if slots <= 0 {
		slots = AutoSlots(w.cpus, w.memory)
	}
	w.limits.Store(&l)
	return w.slots.Swap(int32(slots)) != int32(slots)
}

// refreshLimits reads the settings an administrator may have changed in the UI. A database error
// leaves the current limits in place.
func (w *Worker) refreshLimits(ctx context.Context) {
	l, err := limits.Load(ctx, w.q, limits.FromConfig(w.cfg.Worker))
	if err != nil {
		if ctx.Err() == nil {
			w.log.Warn("could not read the worker settings; keeping the current limits", "error", err.Error())
		}
		return
	}
	old := *w.limits.Load()
	slotsChanged := w.applyLimits(l)
	if l != old {
		w.log.Info("worker limits changed", "scan_slots", w.slots.Load(), "cluster_max_running_scans", l.ClusterMaxRunningScans,
			"max_tools_per_scan", l.MaxToolsPerScan, "max_hosts_per_scan", l.MaxHostsPerScan, "tool_timeout", l.ToolTimeout.String())
	}
	if slotsChanged {
		if err := w.q.SetWorkerSlots(ctx, db.SetWorkerSlotsParams{SlotsTotal: w.slots.Load(), ID: w.ID}); err != nil && ctx.Err() == nil {
			w.log.Warn("could not record the scan slots", "error", err.Error())
		}
	}
}

func (w *Worker) installedSnapshot() map[string]tools.Installation {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string]tools.Installation, len(w.installed))
	for k, v := range w.installed {
		out[k] = v
	}
	return out
}

// detectTools looks for every registered tool and records what it found. Nothing is assumed.
func (w *Worker) detectTools(ctx context.Context) {
	for _, d := range tools.Registry() {
		inst := tools.Detect(ctx, d, w.cfg.Worker.BinDir)
		if d.ID == "screenshot" && w.cfg.Worker.ScreenshotURL != "" {
			// This tool is a service: it is "installed" when its browser answers.
			if v, err := (shots.Client{BaseURL: w.cfg.Worker.ScreenshotURL}).Version(ctx); err != nil {
				inst = tools.Installation{Installed: false, Error: err.Error()}
			} else {
				inst = tools.Installation{Installed: true, Version: v, Details: map[string]any{}}
			}
		}
		w.mu.Lock()
		w.installed[d.ID] = inst
		w.mu.Unlock()
		details, _ := json.Marshal(inst.Details)
		if inst.Details == nil {
			details = []byte("{}")
		}
		if err := w.q.UpsertToolStatus(ctx, db.UpsertToolStatusParams{WorkerID: w.ID, ToolID: d.ID, Installed: inst.Installed,
			Version: inst.Version, Error: inst.Error, Details: details}); err != nil {
			w.log.Error("could not record tool status", "tool_id", d.ID, "error", err.Error())
		}
		if inst.Installed {
			w.log.Info("tool detected", "tool_id", d.ID, "tool_version", inst.Version)
		} else {
			w.log.Warn("tool not available", "tool_id", d.ID, "error", inst.Error)
		}
	}
}

// used is the number of scans this worker has claimed and not finished. It is counted from the
// moment of the claim, not from when the scan's goroutine starts, so the claim loop can never take
// more scans than there are slots.
func (w *Worker) used() int { return int(w.active.Load()) }

// Run blocks until ctx is cancelled, then shuts down gracefully.
func (w *Worker) Run(ctx context.Context) error {
	for _, d := range tools.Registry() {
		if err := w.q.EnsureTool(ctx, db.EnsureToolParams{ID: d.ID, Enabled: true, Config: []byte("{}")}); err != nil {
			return err
		}
	}
	w.refreshLimits(ctx)
	if err := w.q.UpsertWorker(ctx, db.UpsertWorkerParams{ID: w.ID, Hostname: w.ID, Version: w.version, SlotsTotal: w.slots.Load(),
		Cpus: w.cpus, MemoryBytes: w.memory}); err != nil {
		return err
	}
	w.detectTools(ctx)
	w.log.Info("worker started", "slots", w.slots.Load(), "cpus", w.cpus, "memory_bytes", w.memory, "version", w.version,
		"cluster_max_running_scans", w.limits.Load().ClusterMaxRunningScans)

	var scans sync.WaitGroup
	heartbeat := time.NewTicker(w.cfg.Worker.HeartbeatInterval)
	poll := time.NewTicker(w.cfg.Worker.PollInterval)
	redetect := time.NewTicker(10 * time.Minute)
	defer heartbeat.Stop()
	defer poll.Stop()
	defer redetect.Stop()

	deliveries := make(chan struct{})
	go func() {
		defer close(deliveries)
		w.deliverLoop(ctx)
	}()
	// Reads who started a Telegram bot (channels that send to subscribers).
	telegram := make(chan struct{})
	go func() {
		defer close(telegram)
		w.telegramLoop(ctx)
	}()
	// Runs the AI provider connection checks an administrator asked for.
	aiChecks := make(chan struct{})
	go func() {
		defer close(aiChecks)
		w.aiCheckLoop(ctx)
	}()
	// Writes the assistant's answers.
	aiChat := make(chan struct{})
	go func() {
		defer close(aiChat)
		w.aiChatLoop(ctx)
	}()
	// Writes the AI opinions on findings and service scans.
	aiReviews := make(chan struct{})
	go func() {
		defer close(aiReviews)
		w.aiReviewLoop(ctx)
	}()

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-heartbeat.C:
			if err := w.q.HeartbeatWorker(ctx, db.HeartbeatWorkerParams{SlotsUsed: int32(w.used()), ID: w.ID}); err != nil {
				w.log.Warn("heartbeat failed", "error", err.Error())
			}
			w.maintainTemplates(ctx)
		case <-redetect.C:
			w.detectTools(ctx)
		case <-poll.C:
			w.refreshLimits(ctx)
			// Backpressure: never claim more than the free slots, however deep the queue is.
			for w.used() < int(w.slots.Load()) {
				scan, ok := w.claim(ctx)
				if !ok {
					break
				}
				scans.Add(1)
				w.active.Add(1)
				go func() {
					defer scans.Done()
					defer w.active.Add(-1)
					w.runScan(ctx, scan)
				}()
			}
		}
	}

	// Shutdown: stop claiming, interrupt running scans and hand them back for another worker.
	w.log.Info("worker shutting down", "running_scans", w.used())
	w.mu.Lock()
	for _, cancel := range w.running {
		cancel(discovery.ErrShutdown)
	}
	w.mu.Unlock()
	done := make(chan struct{})
	go func() { scans.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(w.cfg.Worker.ShutdownTimeout):
		w.log.Warn("shutdown timeout reached with scans still stopping")
	}
	<-deliveries
	<-telegram
	<-aiChecks
	<-aiChat
	<-aiReviews
	w.log.Info("worker stopped")
	return nil
}

func (w *Worker) claim(ctx context.Context) (db.Scan, bool) {
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		return db.Scan{}, false
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", claimLockID); err != nil {
		return db.Scan{}, false
	}
	scan, err := w.q.WithTx(tx).ClaimScan(ctx, db.ClaimScanParams{WorkerID: w.ID, LeaseSeconds: int32(w.cfg.Worker.LeaseDuration / time.Second),
		MaxRunning: int32(w.limits.Load().ClusterMaxRunningScans)})
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
			w.log.Warn("claim failed", "error", err.Error())
		}
		return db.Scan{}, false
	}
	if err := tx.Commit(ctx); err != nil {
		return db.Scan{}, false
	}
	return scan, true
}

// runGuarded runs a scan and turns a panic into a failed scan, so that one bug cannot end the worker
// with every other scan it runs.
func (w *Worker) runGuarded(ctx context.Context, scan db.Scan, log *slog.Logger) (out discovery.Outcome) {
	defer func() {
		if r := recover(); r != nil {
			log.Error("panic in a scan", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			out = discovery.Crashed()
		}
	}()
	return w.runner.Run(ctx, scan)
}

// safely runs one unit of a background loop (a delivery, a Telegram poll, an AI request). A panic
// is logged and the loop goes on; the unit's lease runs out and it is tried again later.
func (w *Worker) safely(what string, fn func() bool) (more bool) {
	defer func() {
		if r := recover(); r != nil {
			w.log.Error("panic in "+what, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			more = false
		}
	}()
	return fn()
}

func (w *Worker) runScan(parent context.Context, scan db.Scan) {
	log := w.log.With("scan_id", scan.ID.String(), "project_id", scan.ProjectID.String())
	// The scan context deliberately does not inherit cancellation from the worker context:
	// shutdown is delivered as a cause so the runner can tell it apart from a user cancel.
	base, cancel := context.WithCancelCause(context.WithoutCancel(parent))
	ctx, stopTimer := context.WithTimeout(base, time.Duration(scan.TimeoutSeconds)*time.Second)
	defer stopTimer()
	defer cancel(nil)
	// Keyed by scan and attempt: this worker can hold the same scan twice for a moment (a run whose
	// lease ran out, and the run that claimed the scan again), and each must remove only itself.
	key := fmt.Sprintf("%s/%d", scan.ID, scan.Attempt)
	w.mu.Lock()
	w.running[key] = cancel
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		delete(w.running, key)
		w.mu.Unlock()
	}()
	if parent.Err() != nil {
		cancel(discovery.ErrShutdown)
	}

	// Lease renewal doubles as the cancellation channel.
	renewDone := make(chan struct{})
	go func() {
		defer close(renewDone)
		// Renew well inside the lease, and often enough that a user's cancel takes effect quickly.
		lease := w.cfg.Worker.LeaseDuration
		every := min(lease/3, 4*time.Second)
		t := time.NewTicker(every)
		defer t.Stop()
		// The lease was granted when the scan was claimed, a moment before this point.
		renewed := time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				// One renewal must not hang on a dead connection past the next one.
				rctx, done := context.WithTimeout(context.WithoutCancel(ctx), every)
				cancelRequested, err := w.q.RenewScanLease(rctx, db.RenewScanLeaseParams{
					LeaseSeconds: int32(lease / time.Second), ID: scan.ID, WorkerID: w.ID, Attempt: scan.Attempt})
				done()
				switch {
				case errors.Is(err, pgx.ErrNoRows):
					cancel(discovery.ErrLeaseLost)
					return
				case err != nil:
					// A failed renewal does not end the lease: it is ours until it runs out. A short
					// database interruption must not cancel a scan that may have run for hours, so
					// the scan goes on until shortly before the lease ends, and stops then because
					// another worker may take it over.
					if time.Since(renewed) > lease-2*every {
						log.Warn("scan stopped: its lease could not be renewed in time", "error", err.Error())
						cancel(discovery.ErrLeaseLost)
						return
					}
				case cancelRequested:
					cancel(discovery.ErrUserCancelled)
					return
				default:
					renewed = time.Now()
				}
			}
		}
	}()

	log.Info("scan started", "attempt", scan.Attempt, "trigger", scan.Trigger, "baseline", scan.IsBaseline)
	started := time.Now()
	out := w.runGuarded(ctx, scan, log)
	cancel(nil)
	<-renewDone
	// Saving the result is the one step that turns a finished scan into a reported one. A short
	// database fault here would otherwise cost the whole scan (it would run again from the start,
	// or fail without a notification), so it is tried again for a while. Before each further try
	// the lease is renewed, so that the scan is not handed to another worker in the meantime; when
	// the lease turns out to be gone, this run no longer owns the scan and stops.
	owned, err := w.runner.Finalize(parent, scan, w.ID, out)
	for wait, deadline := time.Second, time.Now().Add(w.cfg.Worker.LeaseDuration/2); err != nil && time.Now().Add(wait).Before(deadline); wait = min(2*wait, 5*time.Second) {
		log.Warn("scan result could not be saved; trying again", "error", err.Error(), "state", out.State)
		time.Sleep(wait)
		rctx, done := context.WithTimeout(context.WithoutCancel(parent), 4*time.Second)
		_, rerr := w.q.RenewScanLease(rctx, db.RenewScanLeaseParams{LeaseSeconds: int32(w.cfg.Worker.LeaseDuration / time.Second), ID: scan.ID, WorkerID: w.ID, Attempt: scan.Attempt})
		done()
		if errors.Is(rerr, pgx.ErrNoRows) {
			owned, err = false, nil
			break
		}
		owned, err = w.runner.Finalize(parent, scan, w.ID, out)
	}
	switch {
	case err != nil:
		log.Error("scan result could not be saved", "error", err.Error(), "state", out.State)
	case !owned:
		log.Warn("scan result discarded: this worker no longer owns the scan", "state", out.State)
	default:
		log.Info("scan finished", "state", out.State, "duration_ms", time.Since(started).Milliseconds(), "error", out.Error)
	}
}

// deliverLoop sends queued notifications. A delivery failure never affects a scan.
func (w *Worker) deliverLoop(ctx context.Context) {
	t := time.NewTicker(w.cfg.Worker.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for i := 0; i < 20 && ctx.Err() == nil; i++ {
				if !w.safely("a notification delivery", func() bool { return w.deliverOne(ctx) }) {
					break
				}
			}
		}
	}
}

func (w *Worker) deliverOne(ctx context.Context) bool {
	d, err := w.q.ClaimDelivery(ctx)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
			w.log.Warn("delivery claim failed", "error", err.Error())
		}
		return false
	}
	bg := context.WithoutCancel(ctx)
	log := w.log.With("delivery_id", d.ID.String(), "channel_id", d.ChannelID.String())
	fail := func(msg string, code *int32, retry bool) {
		state, next := "FAILED", time.Now().Add(notify.Backoff(int(d.Attempt)))
		if !retry || d.Attempt >= d.MaxAttempts {
			state = "DEAD"
		}
		if err := w.q.MarkDeliveryFailed(bg, db.MarkDeliveryFailedParams{State: state, LastError: msg, ResponseCode: code, NextAttemptAt: next, ID: d.ID}); err != nil {
			log.Error("could not record delivery failure", "error", err.Error())
		}
		log.Warn("notification not delivered", "state", state, "attempt", d.Attempt, "error", msg)
	}
	ch, err := w.q.GetChannel(ctx, d.ChannelID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		fail("The channel no longer exists.", nil, false)
		return true
	case err != nil:
		// The database could not be asked just now. That says nothing about the channel: try again.
		fail("The channel could not be read from the database.", nil, true)
		return true
	}
	secret, err := w.box.Open(ch.Secret, "channel:"+ch.ID.String())
	if err != nil {
		// Another worker may hold the right key, and a missing key file can be put back: the message
		// is kept and tried again, not thrown away.
		fail("The channel's secret could not be decrypted on this worker (master key missing or changed).", nil, true)
		return true
	}
	var code *int32
	if ch.Kind == "telegram" {
		// One message per recipient: the configured chat and everyone who started the bot.
		c, retry, err := w.sendTelegram(ctx, log, d, ch, string(secret))
		if err != nil {
			fail(err.Error(), c, retry)
			return true
		}
		code = c
	} else {
		cfg := map[string]any{}
		_ = json.Unmarshal(ch.Config, &cfg)
		res, err := notify.Send(ctx, w.notifyCf, ch.Kind, string(secret), cfg, d.Body)
		if res.StatusCode != 0 {
			c := int32(res.StatusCode)
			code = &c
		}
		if err != nil {
			fail(err.Error(), code, res.Retry)
			return true
		}
	}
	if err := w.q.MarkDeliveryDelivered(bg, db.MarkDeliveryDeliveredParams{ResponseCode: code, ID: d.ID}); err != nil {
		log.Error("could not record delivery", "error", err.Error())
	}
	log.Info("notification delivered", "kind", ch.Kind, "attempt", d.Attempt)
	return true
}

// maintainTemplates keeps the Nuclei templates and their catalogue current outside scans: it runs
// an update when an administrator asked for one, when the automatic interval has passed, or when
// this installation has never reported its state. One update at a time; a running vulnerability
// check makes it wait.
func (w *Worker) maintainTemplates(ctx context.Context) {
	if !w.installedSnapshot()["nuclei"].Installed || w.cfg.Worker.ToolDataDir == "" {
		return
	}
	st, err := w.q.GetNucleiState(ctx)
	if err != nil || st.State == "updating" && st.CheckedAt != nil && time.Since(*st.CheckedAt) < 20*time.Minute && w.updating.Load() {
		return
	}
	due := st.UpdateRequestedAt != nil
	if !due && st.CheckedAt == nil {
		// Never reported: do so only if some project actually uses vulnerability checks or
		// templates are already installed, so an unused installation downloads nothing.
		n := 0
		_ = w.pool.QueryRow(ctx, `SELECT count(*) FROM projects WHERE max_intrusiveness >= 3 AND status = 'active'`).Scan(&n)
		due = n > 0 || tools.NucleiTemplatesVersion(w.cfg.Worker.ToolDataDir+"/nuclei") != ""
	}
	if !due && st.CheckedAt != nil {
		if row, err := w.q.GetTool(ctx, "nuclei"); err == nil && row.Enabled {
			d, _ := tools.Lookup("nuclei")
			if h := tools.ParseStored(d, row.Config).Int("auto_update_hours"); h > 0 && time.Since(*st.CheckedAt) > time.Duration(h)*time.Hour {
				due = true
			}
		}
	}
	if !due || !w.updating.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer w.updating.Store(false)
		if err := w.runner.UpdateTemplates(context.WithoutCancel(ctx)); err != nil {
			w.log.Warn("template update failed", "error", err.Error())
		}
	}()
}
