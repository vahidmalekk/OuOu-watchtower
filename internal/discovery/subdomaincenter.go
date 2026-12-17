package discovery

import (
	"context"
	"fmt"
	"time"

	"github.com/watchtower-easm/watchtower/internal/tools"
)

// runSubdomainCenter asks subdomain.center for the subdomains of one authorized domain. It is a
// passive source like crt.sh: what it returns goes through ingestHost, which keeps only host names
// under the domain that was asked about, and its silence is never evidence that a name is gone.
func (x *run) runSubdomainCenter(ctx context.Context, p *plan) {
	x.startExec(ctx, p)
	base := x.Cfg.SubdomainCenterURL
	if base == "" {
		base = tools.SubdomainCenterBaseURL
	}
	// All attempts together, with their pauses, must fit the tool time limit.
	tctx, cancel := context.WithTimeout(ctx, x.Cfg.ToolTimeout)
	defer cancel()
	started := time.Now()
	var findings, rejected int
	res, err := tools.SubdomainCenterQuery(tctx, base, p.input, x.cfg[p.tool], func(name string) {
		if x.ingestHost(ctx, p, name, []string{"subdomain.center"}) {
			findings++
		} else {
			rejected++ // not a hostname under the requested domain
		}
	})
	state, result := "COMPLETED", tools.Result{}
	detail := fmt.Sprintf("%d names in the answer, %d accepted", res.Names, findings)
	if res.Attempts > 1 {
		detail += fmt.Sprintf(" (answered on attempt %d)", res.Attempts)
	}
	switch {
	case err == nil:
	case ctx.Err() != nil:
		state, result, detail = "CANCELLED", tools.Result{ExitCode: -1, Err: err, Cancelled: true}, ""
	case tctx.Err() != nil:
		state, result = "TIMED_OUT", tools.Result{ExitCode: -1, Err: err, TimedOut: true}
		detail = fmt.Sprintf("subdomain.center did not answer in time (%d attempt(s)).", res.Attempts)
	default:
		state, result = "FAILED", tools.Result{ExitCode: -1, Err: err}
		detail = fmt.Sprintf("No names from subdomain.center after %d attempt(s): %s. The next scan asks again.", res.Attempts, err.Error())
	}
	x.log.Info("tool finished", "tool_id", p.tool, "module_id", p.module, "input", p.input, "state", state,
		"findings", findings, "rejected", rejected, "duration_ms", time.Since(started).Milliseconds())
	x.finish(ctx, p, state, result, findings, rejected, detail)
}
