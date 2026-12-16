package discovery

import (
	"context"
	"errors"

	"github.com/watchtower-easm/watchtower/internal/scansnap"
)

// rewind runs first in every run of a scan. The first run saves the state of the project that the
// scan's results will be compared with. A later run of the same scan (the worker was restarted, or
// was lost and the scan was queued again) puts that state back, so that it starts where the first
// run started and reports the changes an uninterrupted scan would have reported. See scansnap.
//
// When the state cannot be saved or put back, the scan still runs: it then behaves as scans did
// before this existed, and says so in a warning, which also marks the scan as partially completed.
func (x *run) rewind(ctx context.Context) {
	restored, err := scansnap.Prepare(ctx, x.Pool, x.scan.ID, x.scan.ProjectID)
	switch {
	case errors.Is(err, scansnap.ErrLost):
		x.warn("this scan was interrupted and started again, but the state saved before it was lost (the database server was restarted): changes found by the interrupted run may not be reported")
	case err != nil && ctx.Err() == nil:
		x.warn("the state before this scan could not be saved or restored, so a restart of this scan would not start from a clean state")
		x.log.Error("scan snapshot failed", "error", err.Error())
	case restored:
		x.count("restarted_from_snapshot", 1)
		x.log.Info("scan started again from the state saved before its first run", "attempt", x.scan.Attempt)
	}
}
