// Package scheduler turns schedules into queued scans and recovers scans whose worker died.
// It runs inside every API process, but only one process acts per tick: each tick takes a
// transaction-scoped advisory lock, so several API replicas are safe.
package scheduler

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/watchtower-easm/watchtower/internal/scansnap"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/tools"
)

const lockID int64 = 0x7774736368656431

// Scheduler is the periodic loop.
type Scheduler struct {
	Pool        *pgxpool.Pool
	Log         *slog.Logger
	Interval    time.Duration
	ScanTimeout time.Duration
	MaxAttempts int32
	lastTick    atomic.Int64
}

// LastTick returns when this process last completed a scheduling pass (zero if never).
func (s *Scheduler) LastTick() time.Time {
	if n := s.lastTick.Load(); n > 0 {
		return time.Unix(0, n).UTC()
	}
	return time.Time{}
}

// Run loops until ctx is cancelled.
func (s *Scheduler) Run(ctx context.Context) {
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	for {
		if err := s.Tick(ctx); err != nil && ctx.Err() == nil {
			s.Log.Warn("scheduler pass failed", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick performs one scheduling pass. It is safe to call concurrently from several processes.
func (s *Scheduler) Tick(ctx context.Context) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	var leader bool
	if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", lockID).Scan(&leader); err != nil {
		return err
	}
	if !leader {
		s.lastTick.Store(time.Now().UnixNano()) // another process is scheduling right now; the loop is alive
		return nil
	}
	// The scheduler runs on the API's connections, whose statements are cut off after a short time
	// for the sake of people waiting for a page. Putting a large project back into the state before
	// a failed scan may take longer and must not be cut off: it would be tried again at every pass.
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = 0"); err != nil {
		return err
	}
	q := db.New(tx)

	// 1. Scans whose worker stopped renewing its lease: retry, or fail when attempts are used up.
	requeued, err := q.RequeueExpiredScans(ctx)
	if err != nil {
		return err
	}
	for _, id := range requeued {
		s.Log.Warn("scan requeued: its worker stopped responding", "scan_id", id.String())
	}
	failed, err := q.FailExpiredScans(ctx)
	if err != nil {
		return err
	}
	for _, f := range failed {
		// What the lost runs stored was never reported in full (no scan result, no notification).
		// The project goes back to the state before the scan, so that the next scan compares with a
		// state that was reported, and reports what this one found. In a savepoint: a failure here
		// must not undo the rest of this pass.
		const gaveUp = "The worker running this scan stopped responding and the retry limit was reached."
		if sp, err := tx.Begin(ctx); err == nil {
			lost, err := scansnap.Abandon(ctx, sp, f.ID, f.ProjectID)
			text := gaveUp + " The project was put back to the state before the scan."
			if err == nil && lost {
				// Nothing could be put back: the scan and the project say so (scansnap.MarkLost).
				text = gaveUp + " " + scansnap.LostText
				err = scansnap.MarkLost(ctx, sp, f.ID, f.ProjectID)
			}
			if err == nil {
				// After the restore, which removes the scan's events: the failure is an alert.
				err = scansnap.RecordFailure(ctx, sp, f.ID, f.ProjectID, "FAILED", text)
			}
			if err != nil {
				// The project could not be put back. The scan is failed for good and nothing will
				// visit it again, so it must not be left looking like an ordinary failure with a
				// half-changed project behind it: the project loses its starting point, which the
				// next scan sets anew, and the saved rows go. If even that cannot be written, the
				// whole pass is undone and tried again at the next one.
				_ = sp.Rollback(ctx)
				s.Log.Error("could not restore the state before a failed scan", "scan_id", f.ID.String(), "error", err.Error())
				if err := scansnap.MarkLost(ctx, tx, f.ID, f.ProjectID); err != nil {
					return err
				}
				if err := scansnap.RecordFailure(ctx, tx, f.ID, f.ProjectID, "FAILED", gaveUp+" "+scansnap.LostText); err != nil {
					return err
				}
				if err := scansnap.Drop(ctx, tx, f.ID); err != nil {
					return err
				}
			} else if err := sp.Commit(ctx); err != nil {
				return err
			}
		}
		_ = q.CloseOpenToolExecutions(ctx, db.CloseOpenToolExecutionsParams{State: "FAILED", Detail: "The worker stopped responding.", ScanID: f.ID})
		s.Log.Error("scan failed: worker lost and retry limit reached", "scan_id", f.ID.String(), "project_id", f.ProjectID.String())
	}

	// 2. Due schedules. A project with an active scan is skipped by the unique index, so a slow
	// scan can never pile up behind itself; the next run is planned from now (missed runs collapse
	// into one).
	due, err := q.ListDueProjects(ctx)
	if err != nil {
		return err
	}
	// The base time limit may have been changed in the UI since this process started.
	scanTimeout := s.ScanTimeout
	if row, err := q.GetWorkerSettings(ctx); err == nil && row.ScanTimeoutMinutes != nil && *row.ScanTimeoutMinutes >= 5 {
		scanTimeout = time.Duration(*row.ScanTimeoutMinutes) * time.Minute
	}
	for _, p := range due {
		next := time.Now().Add(time.Duration(*p.ScanIntervalSeconds) * time.Second)
		if err := q.SetProjectNextScan(ctx, db.SetProjectNextScanParams{NextScanAt: &next, ID: p.ID}); err != nil {
			return err
		}
		scan, err := q.CreateScan(ctx, db.CreateScanParams{ID: uuid.Must(uuid.NewV7()), ProjectID: p.ID, Trigger: "schedule",
			IsBaseline: !p.BaselineDone, TimeoutSeconds: int32(tools.ScanTimeout(scanTimeout, p.MaxIntrusiveness) / time.Second), MaxAttempts: s.MaxAttempts})
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			s.Log.Info("scheduled scan skipped: the project already has an active scan", "project_id", p.ID.String())
		case err != nil:
			return err
		default:
			s.Log.Info("scheduled scan queued", "project_id", p.ID.String(), "scan_id", scan.ID.String(), "next_scan_at", next.UTC())
		}
	}
	if err := q.DeleteStaleWorkers(ctx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.lastTick.Store(time.Now().UnixNano())
	return nil
}
