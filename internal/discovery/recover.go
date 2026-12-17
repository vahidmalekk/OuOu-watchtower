package discovery

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"

	"github.com/watchtower-easm/watchtower/internal/scansnap"
	"github.com/watchtower-easm/watchtower/internal/tools"
)

// What recovery did to a run, for Finalize (Outcome.Recovery).
const (
	recoveryLost       = "lost"       // the saved state was gone or incomplete: nothing was restored
	recoveryUnrestored = "unrestored" // the saved state is there and could not be put back
	recoveryAbandon    = "abandon"    // the scan ends without running again: put the state back
)

// rewind runs first in every run of a scan, before anything is written. The first run saves the
// state of the project that the scan's results will be compared with. A later run of the same scan
// (the worker was restarted, or was lost and the scan was queued again) puts that state back, so
// that it starts where the first run started and reports the changes an uninterrupted scan would
// have reported. See scansnap.
//
// A scan runs only from a state it can vouch for. When the state cannot be saved, the scan does not
// start: nothing has been changed yet. When a later run finds the saved state gone, or cannot put
// it back, the run ends at once as a failed scan, and Finalize deals with what the interrupted run
// left behind.
func (x *run) rewind(ctx context.Context) error {
	restored, err := scansnap.Prepare(ctx, x.Pool, x.scan.ID, x.scan.ProjectID)
	switch {
	case err == nil:
		if restored {
			x.count("restarted_from_snapshot", 1)
			x.log.Info("scan started again from the state saved before its first run", "attempt", x.scan.Attempt)
		}
		return nil
	case errors.Is(err, scansnap.ErrLost):
		x.recovery = recoveryLost
		x.log.Error("scan cannot start again: the state saved before it is no longer complete")
		return errors.New(scansnap.LostText)
	case errors.Is(err, scansnap.ErrNotRestored):
		x.recovery = recoveryUnrestored
		x.log.Error("scan cannot start again: the saved state could not be put back", "error", err.Error())
		return errors.New("This scan was interrupted and could not start again: the state saved before it could not be put back (a database error).")
	default:
		x.log.Error("scan did not start: the state before it could not be saved", "error", err.Error())
		return errors.New("The state of the project could not be saved before the scan, so the scan did not start. Nothing was changed.")
	}
}

// Crashed is the outcome of a run that stopped on a panic. The scan fails, and Finalize puts the
// project back to the state before it, as for a scan that will not run again: what the run stored
// was compared with nothing and reported to nobody.
func Crashed() Outcome {
	return Outcome{State: "FAILED", Error: "The scan stopped on an internal error (see the worker's log). The project was put back to the state before this scan.",
		Stats: map[string]any{"events": map[string]int{}, "warnings": []string{}}, Recovery: recoveryAbandon}
}

// guard is deferred at the top of every goroutine a run starts. A panic there would end the whole
// worker process with every scan it runs; instead it is logged and the step fails.
func (x *run) guard(p *plan) {
	r := recover()
	if r == nil {
		return
	}
	x.log.Error("panic in a scan step", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
	x.mu.Lock()
	x.warnings = append(x.warnings, "a step stopped on an internal error (see the worker's log)")
	x.mu.Unlock()
	if p != nil && (p.state == "PENDING" || p.state == "RUNNING") {
		x.finish(context.Background(), p, "FAILED", tools.Result{ExitCode: -1, Err: fmt.Errorf("internal error: %v", r)}, 0, 0, "Stopped on an internal error.")
	}
}
