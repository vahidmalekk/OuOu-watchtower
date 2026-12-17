// Package discovery runs one scan: it plans tool executions for a project, runs them through the
// tool adapters, normalizes and stores what they find, and detects changes against stored state.
//
// Rules that keep the inventory trustworthy:
//   - Every tool input passes the project's scope; excluded or out-of-scope names are never resolved.
//   - Passive sources are historical datasets: their silence is never evidence that an asset is gone.
//   - An asset becomes inactive only on repeated authoritative "no such name" answers obtained in a
//     tool run that completed. Failed, cancelled or timed-out runs never count against an asset.
//   - Source attribution is additive; de-duplication never drops it.
package discovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/time/rate"

	"github.com/watchtower-easm/watchtower/internal/ai"
	"github.com/watchtower-easm/watchtower/internal/notify"
	"github.com/watchtower-easm/watchtower/internal/scansnap"
	"github.com/watchtower-easm/watchtower/internal/scope"
	"github.com/watchtower-easm/watchtower/internal/shots"
	"github.com/watchtower-easm/watchtower/internal/secretbox"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/tools"
	"github.com/watchtower-easm/watchtower/internal/vhost"
)

// Causes a worker attaches to the scan context.
var (
	ErrUserCancelled = errors.New("cancelled by a user")
	ErrShutdown      = errors.New("worker is shutting down")
	ErrLeaseLost     = errors.New("scan lease was lost")
)

// StateReleased is a pseudo-state: the scan was interrupted by shutdown and must be handed back.
const StateReleased = "RELEASED"

// Config bounds one worker's scan execution.
type Config struct {
	BinDir          string
	ToolTimeout     time.Duration
	MaxToolsPerScan int
	MaxHostsPerScan int
	// AllowInternalProbe permits HTTP probing and port scanning of hosts on private addresses.
	AllowInternalProbe bool
	// ToolDataDir is a persistent, writable directory for data that tools keep between scans
	// (Nuclei's templates). Empty: such tools cannot run.
	ToolDataDir string
	// CrtshURL overrides where crt.sh is reached (tests). Empty: the public service.
	CrtshURL string
	// WaybackURL overrides where the Wayback Machine is reached (tests). Empty: the public service.
	WaybackURL string
	// SubdomainCenterURL overrides where subdomain.center is reached (tests). Empty: the public service.
	SubdomainCenterURL string
	// ScreenshotURL is the address of the screenshot service. Empty: the step is not run.
	ScreenshotURL string
	// NameServerPort overrides the port on which the domains' own name servers are asked (tests).
	// Zero: 53.
	NameServerPort int
}

// Runner executes scans.
type Runner struct {
	Pool      *pgxpool.Pool
	Q         *db.Queries
	Box       *secretbox.Box
	Log       *slog.Logger
	Cfg       Config
	Installed func() map[string]tools.Installation
	// WorkerID names this worker in the Nuclei installation state.
	WorkerID string
	// Limits, when set, supplies the limits for a scan that is about to start (they can be changed
	// while the worker runs). Values that are not positive leave the configured one in place.
	Limits func() (maxTools, maxHosts int, toolTimeout time.Duration)
	// AIClient, when set, replaces the HTTP client used to reach an AI provider (tests).
	AIClient func(ai.Descriptor, time.Duration) *http.Client
	// OnStep, when set, is called with the name of each step as it begins (tests use it to stop a
	// scan at a chosen point).
	OnStep func(step string)
}

// Outcome is the result of a scan run.
type Outcome struct {
	State string
	Error string
	Stats map[string]any
	// Recovery is set when a run that was to start again could not go back to the state saved
	// before the scan (recoveryLost, recoveryUnrestored). Finalize acts on it.
	Recovery string
}

type plan struct {
	id     uuid.UUID
	// counts, when set, replaces the per-line tally for tools whose output lines are not results
	// one to one (Amass prints relationships, several per hostname).
	counts func() (findings, rejected int)
	kind   string // nameservers | wildcard | subfinder | crtsh | wayback | amass | brute | records | liveness | ports | http | vhost | …
	module string
	tool   string
	input  string
	skip   string // non-empty: recorded as SKIPPED with this reason
	state  string
}

type run struct {
	*Runner
	scan      db.Scan
	project   db.Project
	scope     *scope.Scope
	cfg       map[string]tools.Config
	// bruteCfg is the brute-force tool's own configuration (its word lists); its DNS settings are dnsx's.
	bruteCfg tools.Config
	versions  map[string]string
	keys      map[string][]string
	secrets   []string
	log       *slog.Logger
	mu        sync.Mutex // serialises ingestion
	assets    map[string]db.Asset
	seen      map[string]bool
	wildcard  map[string]map[string]bool // seed -> wildcard answer addresses
	// portOpened holds the newly open ports of this scan until the HTTP probe has had its turn, so
	// that the alert can say what answers on the port instead of guessing from its number.
	portOpened []openedPort
	// ipSingles are the authorized single addresses and ipRanged the members of authorized ranges
	// (IPv4). They are scanned directly: no name is involved.
	ipSingles, ipRanged []string
	// auth holds, per authorized hostname, the addresses of the name servers that answer
	// authoritatively for its zone. Empty for a domain: the configured resolvers are used.
	auth map[string][]string
	// tld is the outcome of the TLD brute force, which runs while the scan is prepared (tldsweep.go).
	tld *tldOutcome
	counters  map[string]int
	events    map[string]int
	warnings  []string
	recovery  string // see Outcome.Recovery
	// wildcardUnknown: the question whether the domains answer for any name did not get through.
	// Nothing then tells a real name from a wildcard's answer, so no step guesses names.
	wildcardUnknown bool
	// httpBlackout: no host answered the HTTP probe although some did before. That is taken for a
	// fault of the probe; what the hosts answered last stays, and no host is checked against it.
	httpBlackout bool
	// resolvedNow holds the hosts whose addresses were looked up in this scan. Only these are
	// probed: the address a host had in an earlier scan may belong to someone else by now.
	resolvedNow map[uuid.UUID]bool
	threshold int32
}

func (x *run) count(key string, n int) { x.counters[key] += n }

func (x *run) warn(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	x.warnings = append(x.warnings, msg)
	x.log.Warn("scan warning", "warning", msg)
}

// Run executes a claimed scan to completion and returns its outcome. It does not change the scan's
// state; the caller persists the outcome with Finalize.
func (r *Runner) Run(ctx context.Context, scan db.Scan) Outcome {
	if r.Limits != nil {
		// This scan works on its own copy, so a change during the scan never applies halfway.
		rc := *r
		tools, hosts, timeout := r.Limits()
		if tools > 0 {
			rc.Cfg.MaxToolsPerScan = tools
		}
		if hosts > 0 {
			rc.Cfg.MaxHostsPerScan = hosts
		}
		if timeout > 0 {
			rc.Cfg.ToolTimeout = timeout
		}
		r = &rc
	}
	x := &run{Runner: r, scan: scan, cfg: map[string]tools.Config{}, versions: map[string]string{}, keys: map[string][]string{},
		assets: map[string]db.Asset{}, seen: map[string]bool{}, wildcard: map[string]map[string]bool{}, auth: map[string][]string{},
		counters: map[string]int{}, events: map[string]int{},
		log: r.Log.With("scan_id", scan.ID.String(), "project_id", scan.ProjectID.String())}
	// Before anything is written: save the state this scan compares with, or, when this is not the
	// scan's first run, put it back. A scan that can do neither does not run. See recover.go.
	x.project.ID = scan.ProjectID // for the event that reports the failure
	// Its cancellation was asked for while its worker was already gone, and the scan came back
	// into the queue. It does not run again: it ends as cancelled, and Finalize puts the project
	// back to the state before it, since nothing of what the earlier run stored was reported.
	if scan.CancelRequested {
		_ = x.Q.CloseOpenToolExecutions(context.WithoutCancel(ctx), db.CloseOpenToolExecutionsParams{State: "CANCELLED", Detail: "Not run: the scan was cancelled.", ScanID: scan.ID})
		return Outcome{State: "CANCELLED", Error: "Cancelled by a user. The project was put back to the state before this scan.",
			Stats: map[string]any{"events": map[string]int{}, "warnings": []string{}}, Recovery: recoveryAbandon}
	}
	if err := x.rewind(ctx); err != nil {
		out := x.outcome(ctx, nil, err)
		out.Recovery = x.recovery
		return out
	}
	plans, err := x.prepare(ctx)
	if err != nil {
		x.log.Error("scan could not be prepared", "error", err.Error())
		return x.outcome(ctx, plans, err)
	}
	x.execute(ctx, plans)
	return x.outcome(ctx, plans, nil)
}

func (x *run) usable(d tools.Descriptor, global map[string]db.Tool, project map[string]bool) (bool, string) {
	if g, ok := global[d.ID]; ok && !g.Enabled {
		return false, "disabled globally"
	}
	if on, ok := project[d.ID]; ok && !on {
		return false, "disabled for this project"
	} else if !ok && !d.DefaultEnabled {
		return false, "not enabled for this project"
	}
	if d.Intrusiveness > int(x.project.MaxIntrusiveness) {
		return false, "not permitted: the project is passive-only"
	}
	return true, ""
}

func (x *run) prepare(ctx context.Context) ([]*plan, error) {
	var err error
	if x.project, err = x.Q.GetProject(ctx, x.scan.ProjectID); err != nil {
		return nil, fmt.Errorf("load project: %w", err)
	}
	x.threshold = x.project.InactiveAfterMisses
	targets, err := x.Q.ListTargets(ctx, x.project.ID)
	if err != nil {
		return nil, err
	}
	exclusions, err := x.Q.ListExclusions(ctx, x.project.ID)
	if err != nil {
		return nil, err
	}
	var st []scope.Target
	for _, t := range targets {
		st = append(st, scope.Target{Type: t.Type, Value: t.Value, IncludeSubdomains: t.IncludeSubdomains})
	}
	var se []scope.Exclusion
	for _, e := range exclusions {
		se = append(se, scope.Exclusion{Kind: e.Kind, Value: e.Value})
	}
	x.scope = scope.New(st, se)

	globalRows, err := x.Q.ListTools(ctx)
	if err != nil {
		return nil, err
	}
	global := map[string]db.Tool{}
	for _, g := range globalRows {
		global[g.ID] = g
	}
	ptRows, err := x.Q.ListProjectTools(ctx, x.project.ID)
	if err != nil {
		return nil, err
	}
	projectTools := map[string]bool{}
	for _, p := range ptRows {
		projectTools[p.ToolID] = p.Enabled
	}
	installed := x.Installed()
	for _, d := range tools.Registry() {
		src := d.ID
		if d.SharesConfigWith != "" {
			src = d.SharesConfigWith
		}
		sd, _ := tools.Lookup(src)
		x.cfg[d.ID] = tools.ParseStored(sd, global[src].Config)
		x.versions[d.ID] = installed[d.ID].Version
	}
	if bd, ok := tools.Lookup("dnsx-bruteforce"); ok {
		x.bruteCfg = tools.ParseStored(bd, global[bd.ID].Config)
	}
	x.loadCredentials(ctx)
	// The TLD brute force may add root domains to the project, so it runs before anything is planned
	// and before the stored names are compared with the scope. See tldsweep.go.
	tldPlan := x.sweepTLDs(ctx, st, se, global, projectTools, installed)

	// Scope may have changed since the assets were stored (a new exclusion, a removed target):
	// bring every stored hostname in line before anything is resolved.
	if stored, err := x.Q.ListHostScopes(ctx, x.project.ID); err != nil {
		return nil, err
	} else {
		for _, a := range stored {
			if now := x.scope.ClassifyHost(a.Value); now != a.ScopeStatus {
				if err := x.Q.SetAssetScope(ctx, db.SetAssetScopeParams{ScopeStatus: now, ID: a.ID}); err != nil {
					return nil, err
				}
				x.count("scope_reclassified", 1)
			}
		}
	}
	seeds := x.scope.Seeds()
	hosts := x.scope.Hosts()
	var moreAddrs bool
	var ipv6 int
	x.ipSingles, x.ipRanged, moreAddrs, ipv6 = x.scope.Addresses(x.Cfg.MaxHostsPerScan)
	hasAddrs := len(x.ipSingles)+len(x.ipRanged) > 0
	switch {
	case len(hosts) == 0 && !hasAddrs && ipv6 > 0:
		return nil, errors.New("the project has only IPv6 address targets; addresses are scanned over IPv4 only")
	case len(hosts) == 0 && !hasAddrs:
		return nil, errors.New("the project has no target in scope: add a domain, an IP address or an address range")
	case len(hosts) == 0 && int(x.project.MaxIntrusiveness) < tools.Probe:
		// An address has no DNS to look at: the only way to learn anything about it is to connect to it.
		return nil, errors.New("the project has only IP address targets, and those can only be scanned by connecting to them: switch on the port scan (naabu) or the HTTP probe (httpx) for this project")
	}
	if moreAddrs {
		x.warn("the address ranges hold more than %d addresses; only the first %d are scanned (limit per scan)", x.Cfg.MaxHostsPerScan, x.Cfg.MaxHostsPerScan)
	}
	if ipv6 > 0 && hasAddrs {
		x.warn("%d IPv6 target(s) are not scanned: addresses are scanned over IPv4 only", ipv6)
	}
	// An authorized single address is a host from the start, like an authorized hostname: it is
	// probed even if the port scan finds nothing on it. Members of a range become hosts when the
	// port scan finds something open on them (see runPorts).
	if int(x.project.MaxIntrusiveness) >= tools.Probe {
		for _, ip := range x.ipSingles {
			if _, err := x.addressHost(ctx, ip, "", true); err != nil {
				return nil, err
			}
		}
	}
	// Authorized hostnames are assets from the start, so they are resolved and monitored too.
	for _, h := range hosts {
		typ := "subdomain"
		if scope.RootDomain(h) == h {
			typ = "root_domain"
		}
		if _, _, err := x.ensureAsset(ctx, typ, h, scope.InScope, map[string]any{"target": true}, false); err != nil {
			return nil, err
		}
	}

	var plans []*plan
	if tldPlan != nil {
		plans = append(plans, tldPlan)
	}
	add := func(kind string, d tools.Descriptor, input string) {
		ok, _ := x.usable(d, global, projectTools)
		if !ok {
			return
		}
		p := &plan{id: uuid.Must(uuid.NewV7()), kind: kind, module: d.Module, tool: d.ID, input: input, state: "PENDING"}
		if !installed[d.ID].Installed {
			p.skip = "The tool is not installed on this worker."
			if e := installed[d.ID].Error; e != "" {
				p.skip += " (" + e + ")"
			}
		}
		plans = append(plans, p)
	}
	sub, _ := tools.Lookup("subfinder")
	dnsx, _ := tools.Lookup("dnsx")
	brute, _ := tools.Lookup("dnsx-bruteforce")
	if len(hosts) > 0 && x.cfg["dnsx"].Bool("authoritative") {
		add("nameservers", dnsx, "find the domains' own name servers")
	}
	if len(seeds) > 0 {
		add("wildcard", dnsx, "wildcard check")
	}
	crtsh, _ := tools.Lookup("crtsh")
	wayback, _ := tools.Lookup("wayback")
	amass, _ := tools.Lookup("amass")
	for _, s := range seeds {
		add("subfinder", sub, s)
		add("crtsh", crtsh, s)
		if sc, ok := tools.Lookup("subdomaincenter"); ok {
			add("subcenter", sc, s)
		}
		add("wayback", wayback, s)
		add("amass", amass, s)
		add("brute", brute, s)
	}
	// After the sources above: variations of the names found (alterx), and names an AI model
	// proposes when a provider is connected. See variations.go. Both need dnsx, which checks the
	// proposed names and later resolves the ones that exist.
	if ok, _ := x.usable(dnsx, global, projectTools); ok {
		x.planVariations(ctx, seeds, add)
	}
	// DNS steps need names; a project of addresses alone goes straight to probing.
	if len(hosts) > 0 {
		add("records", dnsx, "resolve hostnames")
		add("liveness", dnsx, "confirm missing names")
	}
	// Active probing (level 2): planned only when the project permits it, see usable().
	naabu, _ := tools.Lookup("naabu")
	httpx, _ := tools.Lookup("httpx")
	add("ports", naabu, "scan open ports")
	// Address targets only: which hostname does each address claim to be?
	if ptr, ok := tools.Lookup("dnsx-ptr"); ok && hasAddrs {
		add("ptr", ptr, "reverse lookup of addresses")
	}
	add("http", httpx, "probe HTTP")
	vh, _ := tools.Lookup("vhost")
	if len(hosts) > 0 { // there is no name to try without a domain
		add("vhost", vh, "look for virtual hosts")
	}
	shot, _ := tools.Lookup("screenshot")
	add("screenshot", shot, "take screenshots")
	// What runs on the open ports that are not web servers (level 3: it also tests the services).
	if nm, ok := tools.Lookup("nmap"); ok {
		add("services", nm, "identify services on open ports")
	}
	// Vulnerability checks (level 3): templates are updated first, every time.
	nuclei, _ := tools.Lookup("nuclei")
	add("nuclei-update", nuclei, "update templates")
	add("nuclei", nuclei, "check for vulnerabilities")
	if len(plans) == 0 {
		return nil, errors.New("no discovery tool can run: every tool is disabled or not permitted for this project")
	}
	if err := x.Q.DeleteToolExecutions(ctx, x.scan.ID); err != nil {
		return nil, err
	}
	for i, p := range plans {
		if err := x.Q.InsertToolExecution(ctx, db.InsertToolExecutionParams{ID: p.id, ScanID: x.scan.ID, Seq: int32(i + 1),
			ModuleID: p.module, ToolID: p.tool, Input: p.input}); err != nil {
			return nil, err
		}
	}
	return plans, nil
}

func (x *run) loadCredentials(ctx context.Context) {
	rows, err := x.Q.ListCredentialSecrets(ctx)
	if err != nil || len(rows) == 0 {
		return
	}
	if x.Box == nil {
		x.warn("API keys are configured but this worker has no master key; running without them")
		return
	}
	for _, row := range rows {
		pt, err := x.Box.Open(row.Secret, "credential:"+row.Provider)
		if err != nil {
			x.warn("API keys for %s could not be decrypted", row.Provider)
			continue
		}
		var keys []string
		if json.Unmarshal(pt, &keys) == nil && len(keys) > 0 {
			x.keys[row.Provider] = keys
			x.secrets = append(x.secrets, keys...)
		}
	}
}

// redact removes every injected secret (and its colon-separated parts) from tool output.
func (x *run) redact(s string) string {
	for _, k := range x.secrets {
		for _, part := range append(strings.Split(k, ":"), k) {
			if len(part) >= 6 {
				s = strings.ReplaceAll(s, part, "[REDACTED]")
			}
		}
	}
	return s
}

func (x *run) step(ctx context.Context, s string) {
	if x.OnStep != nil {
		x.OnStep(s)
	}
	_ = x.Q.SetScanStep(context.WithoutCancel(ctx), db.SetScanStepParams{CurrentStep: s, ID: x.scan.ID})
}

func (x *run) execute(ctx context.Context, plans []*plan) {
	byKind := func(kind string) []*plan {
		var out []*plan
		for _, p := range plans {
			if p.kind == kind {
				out = append(out, p)
			}
		}
		return out
	}
	for _, p := range plans {
		if p.skip != "" {
			x.finish(ctx, p, "SKIPPED", tools.Result{}, 0, 0, p.skip)
		}
	}
	x.recordTLD(ctx, byKind("tld"))
	for _, p := range byKind("nameservers") {
		if ctx.Err() == nil && p.state == "PENDING" {
			x.step(ctx, "Finding the domains' own name servers")
			x.runNameServers(ctx, p)
		}
	}
	for _, p := range byKind("wildcard") {
		if ctx.Err() == nil && p.state == "PENDING" {
			x.step(ctx, "Checking for wildcard DNS")
			x.runWildcard(ctx, p)
		}
	}
	// Enumeration tools are independent of each other: run them concurrently, bounded.
	enum := append(append(append(append(byKind("subfinder"), byKind("crtsh")...), byKind("wayback")...), byKind("brute")...), byKind("amass")...)
	enum = append(enum, byKind("subcenter")...)
	if len(enum) > 0 && ctx.Err() == nil {
		x.step(ctx, "Enumerating subdomains")
		sem := make(chan struct{}, max(1, x.Cfg.MaxToolsPerScan))
		var wg sync.WaitGroup
		for _, p := range enum {
			if p.state != "PENDING" {
				continue
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(p *plan) {
				defer wg.Done()
				defer func() { <-sem }()
				defer x.guard(p)
				if ctx.Err() != nil {
					return
				}
				switch p.kind {
				case "subfinder":
					x.runSubfinder(ctx, p)
				case "crtsh":
					x.runCrtsh(ctx, p)
				case "subcenter":
					x.runSubdomainCenter(ctx, p)
				case "wayback":
					x.runWayback(ctx, p)
				case "amass":
					x.runAmass(ctx, p)
				default:
					x.runBrute(ctx, p)
				}
			}(p)
		}
		wg.Wait()
	}
	x.runVariations(ctx, byKind("permute"), byKind("ai-guess"))
	var negativeEvidenceAllowed bool
	var unresolved []db.ListResolvableHostsRow
	for _, p := range byKind("records") {
		if ctx.Err() == nil && p.state == "PENDING" {
			x.step(ctx, "Resolving hostnames and collecting DNS records")
			unresolved, negativeEvidenceAllowed = x.runRecords(ctx, p)
		}
	}
	for _, p := range byKind("liveness") {
		if ctx.Err() != nil || p.state != "PENDING" {
			continue
		}
		switch {
		case !negativeEvidenceAllowed:
			x.finish(ctx, p, "SKIPPED", tools.Result{}, 0, 0, "Skipped: the resolution step did not complete reliably, so missing names are not treated as evidence.")
		case len(unresolved) == 0:
			x.finish(ctx, p, "COMPLETED", tools.Result{}, 0, 0, "Every known hostname resolved; nothing to confirm.")
		default:
			x.step(ctx, "Confirming names that no longer resolve")
			x.runLiveness(ctx, p, unresolved)
		}
	}
	// Ports first, so that the HTTP probe can also try the open ports it finds.
	for _, p := range byKind("ports") {
		if ctx.Err() == nil && p.state == "PENDING" {
			x.step(ctx, "Scanning open ports")
			x.runPorts(ctx, p)
		}
	}
	for _, p := range byKind("ptr") {
		if ctx.Err() == nil && p.state == "PENDING" {
			x.step(ctx, "Looking up the names of addresses")
			x.runPTR(ctx, p)
		}
	}
	for _, p := range byKind("http") {
		if ctx.Err() == nil && p.state == "PENDING" {
			x.step(ctx, "Probing HTTP and detecting technologies")
			x.runHTTP(ctx, p)
		}
	}
	httpDone := false
	for _, p := range byKind("http") {
		httpDone = httpDone || p.state == "COMPLETED"
	}
	x.reportOpenedPorts(ctx, httpDone)
	for _, p := range byKind("vhost") {
		if ctx.Err() != nil || p.state != "PENDING" {
			continue
		}
		// The check starts from the web addresses the HTTP probe found in this scan or an earlier one.
		x.step(ctx, "Looking for virtual hosts")
		x.runVHosts(ctx, p)
	}
	for _, p := range byKind("screenshot") {
		if ctx.Err() == nil && p.state == "PENDING" {
			x.step(ctx, "Taking screenshots")
			x.runScreenshots(ctx, p)
		}
	}
	for _, p := range byKind("services") {
		if ctx.Err() == nil && p.state == "PENDING" {
			x.step(ctx, "Identifying services on open ports")
			x.runServices(ctx, p)
		}
	}
	templatesReady := false
	for _, p := range byKind("nuclei-update") {
		if ctx.Err() == nil && p.state == "PENDING" {
			x.step(ctx, "Updating vulnerability templates")
			templatesReady = x.runNucleiUpdate(ctx, p)
		}
	}
	for _, p := range byKind("nuclei") {
		if ctx.Err() != nil || p.state != "PENDING" {
			continue
		}
		if !templatesReady {
			x.finish(ctx, p, "SKIPPED", tools.Result{}, 0, 0, "Skipped: no Nuclei templates are installed (the update step did not succeed).")
			continue
		}
		x.step(ctx, "Checking for vulnerabilities")
		httpState := ""
		for _, h := range byKind("http") {
			httpState = h.state
		}
		x.runNuclei(ctx, p, httpState)
	}
}

// runTool executes one invocation and records the execution row. It returns the final state.
func (x *run) runTool(ctx context.Context, p *plan, build func(dir string) (tools.Invocation, error), onLine func([]byte) bool) (string, tools.Result) {
	return x.runToolT(ctx, p, x.Cfg.ToolTimeout, build, onLine, nil)
}

// runToolT is runTool with its own time limit. onLine may be nil (output is not counted). after,
// when set, may correct the final state and returns the detail text stored with the execution.
func (x *run) runToolT(ctx context.Context, p *plan, timeout time.Duration, build func(dir string) (tools.Invocation, error),
	onLine func([]byte) bool, after func(state *string, res tools.Result) string) (string, tools.Result) {
	x.startExec(ctx, p)
	state, res, findings, rejected, ran := x.invoke(ctx, p, timeout, build, onLine)
	if !ran {
		x.finish(ctx, p, "FAILED", res, 0, 0, "")
		return "FAILED", res
	}
	detail := ""
	if after != nil {
		detail = after(&state, res)
	}
	if p.counts != nil {
		findings, rejected = p.counts()
	}
	x.finish(ctx, p, state, res, findings, rejected, detail)
	return state, res
}

func (x *run) startExec(ctx context.Context, p *plan) {
	if err := x.Q.StartToolExecution(ctx, db.StartToolExecutionParams{ToolVersion: x.versions[p.tool], ID: p.id}); err != nil {
		x.log.Error("could not mark tool execution started", "error", err.Error())
	}
}

// invoke runs one invocation of a plan's tool and counts its output lines. It does not touch the
// execution row, so a step that needs several invocations can combine them (see multi). ran is false
// when the program could not even be started.
func (x *run) invoke(ctx context.Context, p *plan, timeout time.Duration, build func(dir string) (tools.Invocation, error),
	onLine func([]byte) bool) (state string, res tools.Result, findings, rejected int, ran bool) {
	dir, err := os.MkdirTemp("", "wt-run-")
	if err != nil {
		return "FAILED", tools.Result{ExitCode: -1, Err: err}, 0, 0, false
	}
	defer os.RemoveAll(dir)
	inv, err := build(dir)
	if err != nil {
		return "FAILED", tools.Result{ExitCode: -1, Err: err}, 0, 0, false
	}
	started := time.Now()
	res = tools.Run(ctx, inv, timeout, func(line []byte) error {
		if onLine == nil {
			return nil
		}
		if onLine(line) {
			findings++
		} else {
			rejected++
		}
		return nil
	}, x.redact)
	rejected += res.Oversized
	state = "COMPLETED"
	switch {
	case res.Cancelled:
		state = "CANCELLED"
	case res.TimedOut:
		state = "TIMED_OUT"
	case res.Err != nil:
		state = "FAILED"
	}
	x.log.Info("tool finished", "tool_id", p.tool, "module_id", p.module, "input", p.input, "state", state,
		"findings", findings, "rejected", rejected, "duration_ms", time.Since(started).Milliseconds(), "exit_code", res.ExitCode)
	return state, res, findings, rejected, true
}

// multi combines the invocations of one step into one outcome: the worst state wins.
type multi struct {
	state    string
	res      tools.Result
	rejected int
}

var stateRank = map[string]int{"": -1, "COMPLETED": 0, "FAILED": 1, "TIMED_OUT": 2, "CANCELLED": 3}

func (m *multi) add(state string, res tools.Result, rejected int) {
	m.rejected += rejected
	stderr := strings.TrimSpace(m.res.Stderr + "\n" + res.Stderr)
	if stateRank[state] > stateRank[m.state] {
		m.state, m.res = state, res
	}
	m.res.Stderr = stderr
}

// final is the state of the step; a step that had nothing to run completed.
func (m *multi) final() string {
	if m.state == "" {
		return "COMPLETED"
	}
	return m.state
}

func (x *run) finish(ctx context.Context, p *plan, state string, res tools.Result, findings, rejected int, detail string) {
	p.state = state
	errText := ""
	if res.Err != nil && state != "COMPLETED" {
		errText = x.redact(res.Err.Error())
	}
	var exit *int32
	if state != "SKIPPED" && detail == "" || res.ExitCode != 0 {
		e := int32(res.ExitCode)
		exit = &e
	}
	if detail == "" && strings.Contains(res.Stderr, "failed to resolve") {
		for _, l := range strings.Split(res.Stderr, "\n") {
			if strings.Contains(l, "failed to resolve") {
				detail = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "[WRN]"))
			}
		}
	}
	err := x.Q.FinishToolExecution(context.WithoutCancel(ctx), db.FinishToolExecutionParams{State: state, ExitCode: exit,
		Findings: int32(findings), Rejected: int32(rejected), Error: truncate(errText, 500), StderrTail: truncate(res.Stderr, 4000),
		Detail: truncate(detail, 2000), ID: p.id})
	if err != nil {
		x.log.Error("could not record tool execution result", "error", err.Error())
	}
}

func truncate(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			return r
		}
		return -1
	}, s)
	if len(s) > n {
		// Cut at a character boundary: half a character is not valid text and the database refuses it.
		return strings.ToValidUTF8(s[:n], "")
	}
	return s
}

func randomLabel() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "wt-" + hex.EncodeToString(b)
}

func seedOf(host string, seeds []string) string {
	best := ""
	for _, s := range seeds {
		if (host == s || strings.HasSuffix(host, "."+s)) && len(s) > len(best) {
			best = s
		}
	}
	return best
}

// runWildcard resolves random labels under each seed. If they resolve, the zone has wildcard DNS and
// names that merely match the wildcard answer must not be treated as verified assets.
func (x *run) runWildcard(ctx context.Context, p *plan) {
	seeds := x.scope.Seeds()
	probe := map[string]string{}
	var hosts []string
	for _, s := range seeds {
		for i := 0; i < 3; i++ {
			h := randomLabel() + "." + s
			probe[h] = s
			hosts = append(hosts, h)
		}
	}
	x.startExec(ctx, p)
	var m multi
	results, _, _ := x.resolve(ctx, p, hosts, &m)
	answered := 0
	for h, f := range results {
		s := probe[h]
		for _, t := range []string{"A", "AAAA", "CNAME"} {
			for _, v := range f.Records[t] {
				if x.wildcard[s] == nil {
					x.wildcard[s] = map[string]bool{}
				}
				x.wildcard[s][strings.ToLower(strings.TrimSuffix(v, "."))] = true
			}
		}
		answered++
	}
	state := m.final()
	x.finish(ctx, p, state, m.res, answered, m.rejected, "")
	if state != "COMPLETED" {
		x.wildcardUnknown = true
		x.warn("the wildcard DNS check did not complete, so no names were guessed in this scan (brute force, variations, AI guesses): a guessed name could not be told apart from a wildcard's answer")
		return
	}
	for s, set := range x.wildcard {
		var ips []string
		for ip := range set {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		x.count("wildcard_zones", 1)
		if a, ok := x.assets[assetKey(typeOf(s), s)]; ok {
			x.mergeAttributes(ctx, a, map[string]any{"wildcard_dns": true, "wildcard_answers": ips})
		}
		x.log.Info("wildcard DNS detected", "domain", s, "answers", ips)
	}
	for _, s := range seeds {
		if x.wildcard[s] == nil {
			if a, ok := x.assets[assetKey(typeOf(s), s)]; ok {
				x.mergeAttributes(ctx, a, map[string]any{"wildcard_dns": false})
			}
		}
	}
}

func typeOf(host string) string {
	if scope.RootDomain(host) == host {
		return "root_domain"
	}
	return "subdomain"
}

// matchesWildcard reports whether every address a name resolved to is a wildcard answer of its zone.
func (x *run) matchesWildcard(host string, f tools.Finding) bool {
	seed := seedOf(host, x.scope.Seeds())
	set := x.wildcard[seed]
	if len(set) == 0 || host == seed {
		return false
	}
	n := 0
	for _, t := range []string{"A", "AAAA"} {
		for _, v := range f.Records[t] {
			n++
			if !set[strings.ToLower(v)] {
				return false
			}
		}
	}
	if n > 0 {
		return true
	}
	// An answer without addresses comes from the domain's own name server when the wildcard is an
	// alias that leaves the zone: such a server returns the alias and nothing more. The alias is the
	// wildcard answer then.
	for _, v := range f.Records["CNAME"] {
		if set[strings.ToLower(strings.TrimSuffix(v, "."))] {
			return true
		}
	}
	return false
}

func (x *run) runSubfinder(ctx context.Context, p *plan) {
	x.runTool(ctx, p, func(dir string) (tools.Invocation, error) {
		return tools.SubfinderInvocation(x.Cfg.BinDir, dir, p.input, x.cfg["subfinder"], x.keys)
	}, func(line []byte) bool {
		f, ok := tools.ParseSubfinderLine(line)
		if !ok {
			return false
		}
		return x.ingestHost(ctx, p, f.Host, f.Providers)
	})
}

// runAmass runs Amass for one domain. Its output is a list of relationships between names, addresses,
// netblocks and organisations; only the hostnames under the requested domain are results here.
func (x *run) runAmass(ctx context.Context, p *plan) {
	cfg := x.cfg["amass"]
	seen := map[string]bool{}
	var lines, outside, accepted, refused int
	p.counts = func() (int, int) { return accepted, refused }
	// Amass enforces its own time limit; the process limit is a backstop two minutes later.
	timeout := time.Duration(cfg.Int("max_minutes")+2) * time.Minute
	x.runToolT(ctx, p, timeout, func(dir string) (tools.Invocation, error) {
		return tools.AmassInvocation(x.Cfg.BinDir, dir, p.input, cfg)
	}, func(line []byte) bool {
		if len(bytes.TrimSpace(line)) == 0 {
			return true
		}
		names, ok := tools.ParseAmassLine(line)
		if !ok {
			refused++ // not a relationship line
			return false
		}
		lines++
		for _, n := range names {
			if seen[n] {
				continue
			}
			seen[n] = true
			if n != p.input && !strings.HasSuffix(n, "."+p.input) {
				outside++ // a mail or name server of another organisation: not a subdomain
				continue
			}
			if x.ingestHost(ctx, p, n, nil) {
				accepted++
			} else {
				refused++
			}
		}
		return true
	}, func(state *string, res tools.Result) string {
		return fmt.Sprintf("%d relationship lines read; %d hostnames outside the domain ignored.", lines, outside)
	})
}

// runWayback asks the Wayback Machine's index which hostnames under the domain it has archived pages
// for. Like crt.sh there is no process to run. Only hostnames are kept, never the archived URLs.
func (x *run) runWayback(ctx context.Context, p *plan) {
	if err := x.Q.StartToolExecution(ctx, db.StartToolExecutionParams{ToolVersion: x.versions[p.tool], ID: p.id}); err != nil {
		x.log.Error("could not mark tool execution started", "error", err.Error())
	}
	base := x.Cfg.WaybackURL
	if base == "" {
		base = tools.WaybackBaseURL
	}
	tctx, cancel := context.WithTimeout(ctx, x.Cfg.ToolTimeout)
	defer cancel()
	started := time.Now()
	var findings, outside int
	res, err := tools.WaybackQuery(tctx, base, p.input, x.cfg["wayback"], func(host string) {
		// Archived pages link everywhere; a name outside the domain is not a result of this lookup.
		if host != p.input && !strings.HasSuffix(host, "."+p.input) {
			outside++
			return
		}
		if x.ingestHost(ctx, p, host, []string{"web.archive.org"}) {
			findings++
		} else {
			outside++
		}
	})
	state, result := "COMPLETED", tools.Result{}
	detail := fmt.Sprintf("%d archived URLs read, %d hostnames under the domain", res.URLs, findings)
	if res.Attempts > 1 {
		detail += fmt.Sprintf(" (answered on attempt %d)", res.Attempts)
	}
	switch {
	case err == nil:
	case ctx.Err() != nil:
		state, result, detail = "CANCELLED", tools.Result{ExitCode: -1, Err: err, Cancelled: true}, ""
	case tctx.Err() != nil:
		state, result = "TIMED_OUT", tools.Result{ExitCode: -1, Err: err, TimedOut: true}
		detail = fmt.Sprintf("The Wayback Machine did not answer in time (%d attempt(s)).", res.Attempts)
	default:
		state, result = "FAILED", tools.Result{ExitCode: -1, Err: err}
		detail = fmt.Sprintf("No names from the Wayback Machine after %d attempt(s): %s. The next scan asks again.", res.Attempts, err.Error())
	}
	x.log.Info("tool finished", "tool_id", p.tool, "module_id", p.module, "input", p.input, "state", state,
		"findings", findings, "rejected", outside, "duration_ms", time.Since(started).Milliseconds())
	x.finish(ctx, p, state, result, findings, outside, detail)
}

// runCrtsh asks crt.sh for the names on every certificate issued under the domain. There is no
// process to run: the query is made from the worker itself.
func (x *run) runCrtsh(ctx context.Context, p *plan) {
	if err := x.Q.StartToolExecution(ctx, db.StartToolExecutionParams{ToolVersion: x.versions[p.tool], ID: p.id}); err != nil {
		x.log.Error("could not mark tool execution started", "error", err.Error())
	}
	base := x.Cfg.CrtshURL
	if base == "" {
		base = tools.CrtshBaseURL
	}
	cfg := x.cfg["crtsh"]
	// All attempts together, with their pauses, must fit the tool time limit.
	tctx, cancel := context.WithTimeout(ctx, x.Cfg.ToolTimeout)
	defer cancel()
	started := time.Now()
	var findings, rejected int
	res, err := tools.CrtshQuery(tctx, base, p.input, cfg, func(name string) {
		if x.ingestHost(ctx, p, name, []string{"crt.sh"}) {
			findings++
		} else {
			rejected++ // not a hostname under the requested domain
		}
	})
	state, result := "COMPLETED", tools.Result{}
	detail := fmt.Sprintf("%d certificate entries, %d distinct names", res.Certificates, findings+rejected)
	if res.Attempts > 1 {
		detail += fmt.Sprintf(" (answered on attempt %d)", res.Attempts)
	}
	switch {
	case err == nil:
	case ctx.Err() != nil:
		state, result, detail = "CANCELLED", tools.Result{ExitCode: -1, Err: err, Cancelled: true}, ""
	case tctx.Err() != nil:
		state, result = "TIMED_OUT", tools.Result{ExitCode: -1, Err: err, TimedOut: true}
		detail = fmt.Sprintf("crt.sh did not answer in time (%d attempt(s)).", res.Attempts)
	default:
		state, result = "FAILED", tools.Result{ExitCode: -1, Err: err}
		detail = fmt.Sprintf("No names from crt.sh after %d attempt(s): %s. The service is often overloaded; the next scan asks again.", res.Attempts, err.Error())
	}
	x.log.Info("tool finished", "tool_id", p.tool, "module_id", p.module, "input", p.input, "state", state,
		"findings", findings, "rejected", rejected, "duration_ms", time.Since(started).Milliseconds())
	x.finish(ctx, p, state, result, findings, rejected, detail)
}

func (x *run) runBrute(ctx context.Context, p *plan) {
	if x.wildcardUnknown {
		x.finish(ctx, p, "SKIPPED", tools.Result{}, 0, 0, "Not run: the wildcard DNS check did not complete, so a guessed name could not be told apart from a wildcard's answer.")
		return
	}
	all := tools.BruteWords(x.bruteCfg)
	if len(all) == 0 {
		x.finish(ctx, p, "SKIPPED", tools.Result{}, 0, 0, "Nothing to try: the built-in word list is switched off and your own word list is empty.")
		return
	}
	// A name in the project's exclusions is never asked about.
	words := all[:0:0]
	for _, w := range all {
		if x.scope.ClassifyHost(w+"."+p.input) == scope.InScope {
			words = append(words, w)
		}
	}
	leftOut := len(all) - len(words)
	if len(words) == 0 {
		x.finish(ctx, p, "SKIPPED", tools.Result{}, 0, 0, fmt.Sprintf("Nothing to try: all %d words make names that are in the project's exclusions.", leftOut))
		return
	}
	filtered := 0
	// The domain's own name servers answer first-hand and without the rate limits of public resolvers.
	own := x.authFor(p.input)
	x.runToolT(ctx, p, x.Cfg.ToolTimeout, func(dir string) (tools.Invocation, error) {
		return tools.DnsxBruteInvocation(x.Cfg.BinDir, dir, p.input, tools.WithResolvers(x.cfg["dnsx-bruteforce"], own), words)
	}, func(line []byte) bool {
		f, ok := tools.ParseDnsxLine(line)
		if !ok {
			return false
		}
		h, err := scope.CanonicalHost(f.Host)
		if err != nil {
			return false
		}
		x.mu.Lock()
		wild := x.matchesWildcard(h, f)
		x.mu.Unlock()
		if wild {
			filtered++
			return false
		}
		return x.ingestHost(ctx, p, h, nil)
	}, func(state *string, res tools.Result) string {
		detail := fmt.Sprintf("%d words tried.", len(words))
		if len(own) > 0 {
			detail = fmt.Sprintf("%d words tried at the domain's own name servers.", len(words))
		}
		if leftOut > 0 {
			detail += fmt.Sprintf(" %d left out: they make names that are in the project's exclusions.", leftOut)
		}
		if filtered > 0 {
			detail += fmt.Sprintf(" %d of the names that resolved only match the domain's wildcard answer (it answers for any name) and were discarded.", filtered)
		}
		if strings.Contains(res.Stderr, "failed to resolve") {
			detail += " Some queries failed; lower the rate limit or raise the attempts in dnsx's settings if names are missing."
		}
		return detail
	})
	if filtered > 0 {
		x.mu.Lock()
		x.count("wildcard_filtered", filtered)
		x.mu.Unlock()
	}
}

func assetKey(typ, value string) string { return typ + "|" + value }

// ensureAsset returns the canonical asset, creating it if needed. Callers hold x.mu, except during
// single-threaded phases.
func (x *run) ensureAsset(ctx context.Context, typ, value, scopeStatus string, attrs map[string]any, lock bool) (db.Asset, bool, error) {
	if lock {
		x.mu.Lock()
		defer x.mu.Unlock()
	}
	key := assetKey(typ, value)
	if a, ok := x.assets[key]; ok {
		return a, false, nil
	}
	a, err := x.Q.GetAssetByKey(ctx, db.GetAssetByKeyParams{ProjectID: x.project.ID, Type: typ, Value: value})
	if err == nil {
		if err := x.Q.TouchAsset(ctx, db.TouchAssetParams{ScopeStatus: scopeStatus, ID: a.ID}); err != nil {
			return a, false, err
		}
		a.ScopeStatus = scopeStatus
		x.assets[key] = a
		return a, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return db.Asset{}, false, err
	}
	raw := []byte("{}")
	if attrs != nil {
		raw, _ = json.Marshal(attrs)
	}
	root := ""
	if typ == "root_domain" || typ == "subdomain" {
		root = scope.RootDomain(value)
	} else if h, ok := attrs["host"].(string); ok {
		root = scope.RootDomain(h)
	}
	a, err = x.Q.InsertAsset(ctx, db.InsertAssetParams{ID: uuid.Must(uuid.NewV7()), ProjectID: x.project.ID, Type: typ, Value: value,
		RootDomain: root, ScopeStatus: scopeStatus, FirstScanID: &x.scan.ID, Attributes: raw})
	if err != nil {
		return db.Asset{}, false, err
	}
	x.assets[key] = a
	x.count("new_"+typ, 1)
	return a, true, nil
}

func (x *run) mergeAttributes(ctx context.Context, a db.Asset, add map[string]any) {
	cur := map[string]any{}
	_ = json.Unmarshal(a.Attributes, &cur)
	for k, v := range add {
		cur[k] = v
	}
	raw, _ := json.Marshal(cur)
	if err := x.Q.SetAssetAttributes(ctx, db.SetAssetAttributesParams{Attributes: raw, ID: a.ID}); err == nil {
		a.Attributes = raw
		x.assets[assetKey(a.Type, a.Value)] = a
	}
}

// ingestHost normalizes one hostname reported by an enumeration tool and stores it with its source.
// It returns false when the value is rejected.
func (x *run) ingestHost(ctx context.Context, p *plan, rawHost string, providers []string) bool {
	h, err := scope.CanonicalHost(strings.TrimPrefix(strings.TrimSpace(rawHost), "*."))
	if err != nil {
		return false
	}
	seed := p.input
	if h != seed && !strings.HasSuffix(h, "."+seed) {
		return false // a tool must not widen the scan beyond the domain it was asked about
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	dedup := p.tool + "|" + h
	if x.seen[dedup] {
		return true
	}
	x.seen[dedup] = true
	sc := x.scope.ClassifyHost(h)
	a, isNew, err := x.ensureAsset(ctx, typeOf(h), h, sc, nil, false)
	if err != nil {
		x.log.Error("could not store asset", "error", err.Error())
		return false
	}
	if len(providers) == 0 {
		providers = []string{""}
	}
	for _, prov := range providers {
		if err := x.Q.UpsertAssetSource(ctx, db.UpsertAssetSourceParams{AssetID: a.ID, ToolID: p.tool, Provider: prov}); err != nil {
			x.log.Error("could not store asset source", "error", err.Error())
		}
	}
	x.observe(ctx, p, a, map[string]any{"providers": providers})
	if h != seed {
		if rootAsset, ok := x.assets[assetKey(typeOf(seed), seed)]; ok {
			_ = x.Q.UpsertRelationship(ctx, db.UpsertRelationshipParams{FromAssetID: a.ID, ToAssetID: rootAsset.ID, Type: "subdomain_of"})
		}
	}
	if isNew && sc == scope.Excluded {
		x.count("excluded_found", 1) // recorded, but an excluded name is never announced
	} else if isNew {
		sev := "medium"
		if sc != scope.InScope {
			sev = "low"
		}
		src := p.tool
		if providers[0] != "" {
			src += " (" + strings.Join(providers, ", ") + ")"
		}
		x.event(ctx, "ASSET_DISCOVERED", sev, &a, "New subdomain "+h+" — found by "+src, nil,
			map[string]any{"type": a.Type, "value": h, "scope_status": sc}, map[string]any{"module": p.module, "tool": p.tool, "providers": providers}, "")
	}
	return true
}

func (x *run) observe(ctx context.Context, p *plan, a db.Asset, attrs map[string]any) {
	raw, _ := json.Marshal(attrs)
	prov := ""
	if ps, ok := attrs["providers"].([]string); ok && len(ps) > 0 {
		prov = strings.Join(ps, ",")
	}
	if err := x.Q.InsertObservation(ctx, db.InsertObservationParams{ID: uuid.Must(uuid.NewV7()), ProjectID: x.project.ID, ScanID: x.scan.ID,
		ToolExecutionID: &p.id, AssetID: a.ID, ToolID: p.tool, Provider: truncate(prov, 200), Attributes: raw}); err != nil {
		x.log.Error("could not store observation", "error", err.Error())
	}
	x.count("observations", 1)
}

// event stores a change event. The de-duplication key makes re-processing a scan harmless.
func (x *run) event(ctx context.Context, typ, severity string, a *db.Asset, summary string, prev, cur any, source map[string]any, dedupExtra string) {
	var assetID *uuid.UUID
	key := typ + "|" + x.scan.ID.String() + "|" + dedupExtra
	baseline := false
	if a != nil {
		assetID = &a.ID
		key = fmt.Sprintf("%s|%s|%d|%s", typ, a.ID, a.Generation, dedupExtra)
		// A vulnerability or a virtual host is worth reporting whenever it is first seen, the first scan included.
		baseline = x.scan.IsBaseline && !strings.HasPrefix(typ, "VULNERABILITY_") && typ != "VHOST_FOUND"
	}
	sum := sha256.Sum256([]byte(key))
	toJSON := func(v any) []byte {
		if v == nil {
			return []byte("{}")
		}
		b, err := json.Marshal(v)
		if err != nil {
			return []byte("{}")
		}
		return b
	}
	// Not cancelled with the scan: the change it reports is already stored, and an event lost here
	// would never be written (a cancelled or timed-out scan does not run again).
	n, err := x.Q.InsertEvent(context.WithoutCancel(ctx), db.InsertEventParams{ID: uuid.Must(uuid.NewV7()), ProjectID: x.project.ID, Type: typ, Severity: severity,
		AssetID: assetID, ScanID: &x.scan.ID, Summary: truncate(summary, 500), Previous: toJSON(prev), Current: toJSON(cur),
		Source: toJSON(source), Baseline: baseline, DedupKey: hex.EncodeToString(sum[:])})
	if err != nil {
		x.log.Error("could not store event", "event_type", typ, "error", err.Error())
		return
	}
	if n == 1 {
		x.events[typ]++
	}
}

func canonicalRecord(typ, v string) (string, bool) {
	v = strings.TrimSpace(v)
	switch typ {
	case "A", "AAAA":
		a, err := netip.ParseAddr(v)
		if err != nil {
			return "", false
		}
		return a.Unmap().String(), true
	case "CNAME", "MX", "NS":
		h, err := scope.CanonicalHost(v)
		if err != nil {
			return "", false
		}
		return h, true
	case "TXT":
		v = truncate(strings.ReplaceAll(v, "\n", " "), 500)
		return v, v != ""
	}
	return "", false
}

// runRecords resolves every in-scope hostname and applies the results. It returns the hosts that
// produced no answer and whether negative evidence may be used in this scan.
func (x *run) runRecords(ctx context.Context, p *plan) ([]db.ListResolvableHostsRow, bool) {
	rows, err := x.Q.ListResolvableHosts(ctx, x.project.ID)
	if err != nil {
		x.finish(ctx, p, "FAILED", tools.Result{ExitCode: -1, Err: err}, 0, 0, "")
		return nil, false
	}
	capped := false
	if limit := x.Cfg.MaxHostsPerScan; limit > 0 && len(rows) > limit {
		x.warn("%d hostnames are known but only %d are resolved per scan (limit)", len(rows), limit)
		rows, capped = rows[:limit], true
	}
	byHost := map[string]db.ListResolvableHostsRow{}
	hosts := make([]string, 0, len(rows))
	verifiedBefore := 0
	for _, r := range rows {
		byHost[r.Value] = r
		hosts = append(hosts, r.Value)
		if r.Verification == "verified" && r.Status == "active" {
			verifiedBefore++
		}
	}
	x.startExec(ctx, p)
	var m multi
	results, partial, firstHand := x.resolve(ctx, p, hosts, &m)
	state := m.final()
	detail := ""
	if firstHand > 0 && !strings.Contains(m.res.Stderr, "failed to resolve") {
		detail = fmt.Sprintf("%d of %d hostnames have records; %d were answered by their domain's own name servers.", len(results), len(hosts), firstHand)
	}
	x.finish(ctx, p, state, m.res, len(results), m.rejected, detail)
	completed := state == "COMPLETED"
	// Positive answers are valid evidence even from a run that later failed. An answer that may be
	// incomplete (see resolve) never counts against a stored record.
	for _, h := range hosts {
		if f, ok := results[h]; ok {
			x.applyResolution(ctx, p, byHost[h], f, completed && !partial[h])
		}
	}
	x.count("hosts_checked", len(hosts))
	x.count("hosts_resolved", len(results))
	var unresolved []db.ListResolvableHostsRow
	for _, r := range rows {
		if _, ok := results[r.Value]; !ok && r.Status == "active" && r.Verification == "verified" {
			unresolved = append(unresolved, r)
		}
	}
	if !completed {
		return nil, false
	}
	// If nothing at all resolved although assets were verified before, the resolver is the likely
	// culprit, not a simultaneous disappearance of the whole attack surface.
	if len(results) == 0 && verifiedBefore > 0 {
		x.warn("no hostname resolved although %d were verified before; treated as a resolver failure, no asset was marked missing", verifiedBefore)
		return nil, false
	}
	_ = capped
	return unresolved, true
}

// reportedPassively reports whether a source other than DNS guessing or resolution named the asset.
func (x *run) reportedPassively(ctx context.Context, assetID uuid.UUID) bool {
	srcs, err := x.Q.ListAssetSources(ctx, assetID)
	if err != nil {
		return false
	}
	for _, s := range srcs {
		// The virtual host scan tries names itself, some of them guessed: it is not an outside report.
		if !strings.HasPrefix(s.ToolID, "dnsx") && s.ToolID != "vhost" {
			return true
		}
	}
	return false
}

func (x *run) applyResolution(ctx context.Context, p *plan, row db.ListResolvableHostsRow, f tools.Finding, completed bool) {
	host := row.Value
	asset, ok := x.assets[assetKey(row.Type, host)]
	if !ok {
		a, err := x.Q.GetAssetByKey(ctx, db.GetAssetByKeyParams{ProjectID: x.project.ID, Type: row.Type, Value: host})
		if err != nil {
			return
		}
		asset = a
		x.assets[assetKey(row.Type, host)] = a
	}
	// CDN/WAF: what dnsx recognised, or else the extra ranges (built in, plus the operator's own).
	cdnName := f.CDNName
	if cdnName == "" {
		cdnName = tools.MatchCDN(append(append([]string{}, f.Records["A"]...), f.Records["AAAA"]...), x.cfg["dnsx"].List("extra_cdn_ranges"))
	}
	// A host that was behind a CDN or WAF and still is gets different addresses all the time: the
	// provider hands them out from its pool. That is not a change of the host, so it raises no
	// event. Moving onto a CDN, or off one (the origin becomes reachable directly), still does.
	cdnRotation := cdnName != "" && row.CdnName != ""
	if x.matchesWildcard(host, f) {
		x.mergeAttributes(ctx, asset, map[string]any{"wildcard_match": true})
		// In a wildcard zone resolution proves nothing, so a guessed name is never an asset. A name an
		// outside source has seen in use (certificate logs, passive DNS) is different: it is evidence
		// that the name is real, so it is verified and goes on to the HTTP and vulnerability checks.
		if !x.reportedPassively(ctx, asset.ID) {
			x.count("wildcard_filtered", 1)
			// Still record where the name points, so the inventory shows its addresses and CDN.
			var addrs []string
			for _, typ := range []string{"A", "AAAA"} {
				for _, raw := range f.Records[typ] {
					if v, ok := canonicalRecord(typ, raw); ok {
						addrs = append(addrs, v)
					}
				}
			}
			sort.Strings(addrs)
			if err := x.Q.UpsertHostAddresses(ctx, db.UpsertHostAddressesParams{AssetID: asset.ID, ProjectID: x.project.ID, Ips: addrs, CdnChecked: true, CdnName: truncate(cdnName, 60)}); err == nil {
				x.markResolved(asset.ID)
			}
			return
		}
		x.count("wildcard_passive_accepted", 1)
	}
	hostFresh := row.Verification != "verified"
	if row.Status == "inactive" {
		if err := x.Q.ReactivateAsset(ctx, asset.ID); err == nil {
			asset.Generation++
			asset.Status = "active"
			x.assets[assetKey(row.Type, host)] = asset
			x.event(ctx, "ASSET_REDISCOVERED", "low", &asset, host+" resolves again after being inactive",
				map[string]any{"status": "inactive"}, map[string]any{"status": "active"}, map[string]any{"module": p.module, "tool": p.tool}, "")
		}
	}
	if hostFresh {
		x.event(ctx, "ASSET_VERIFIED", "info", &asset, host+" verified by DNS resolution",
			map[string]any{"verification": "unverified"}, map[string]any{"verification": "verified"}, map[string]any{"module": p.module, "tool": p.tool}, "")
		x.count("newly_verified", 1)
	}
	_ = x.Q.UpsertAssetSource(ctx, db.UpsertAssetSourceParams{AssetID: asset.ID, ToolID: p.tool, Provider: ""})
	x.observe(ctx, p, asset, map[string]any{"records": f.Records, "status": f.Status})

	stored, err := x.Q.ListDNSRecordsForHost(ctx, db.ListDNSRecordsForHostParams{ProjectID: x.project.ID, Host: host})
	if err != nil {
		x.log.Error("could not load stored DNS records", "error", err.Error())
		return
	}
	storedByValue := map[string]db.Asset{}
	prevIPs := map[string]bool{}
	for _, s := range stored {
		storedByValue[s.Value] = s
		if s.Status == "active" && (strings.Contains(s.Value, " A ") || strings.Contains(s.Value, " AAAA ")) {
			prevIPs[s.Value[strings.LastIndexByte(s.Value, ' ')+1:]] = true
		}
	}
	observed := map[string]bool{}
	curIPs := map[string]bool{}
	types := make([]string, 0, len(f.Records))
	for t := range f.Records {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, typ := range types {
		for _, rawV := range f.Records[typ] {
			v, ok := canonicalRecord(typ, rawV)
			if !ok {
				x.count("records_rejected", 1)
				continue
			}
			value := host + " " + typ + " " + v
			if observed[value] {
				continue
			}
			observed[value] = true
			if typ == "A" || typ == "AAAA" {
				curIPs[v] = true
			}
			rec, isNew, err := x.ensureAsset(ctx, "dns_record", value, asset.ScopeStatus, map[string]any{"host": host, "type": typ, "data": v}, false)
			if err != nil {
				continue
			}
			src := map[string]any{"module": p.module, "tool": p.tool}
			quiet := cdnRotation && (typ == "A" || typ == "AAAA") // see cdnRotation: the record is stored, not announced
			switch {
			case isNew && !hostFresh:
				if !quiet {
					x.event(ctx, "DNS_RECORD_ADDED", "low", &rec, "New DNS record: "+value, nil, map[string]any{"host": host, "type": typ, "data": v}, src, "")
				}
			case !isNew && rec.Status == "inactive":
				if err := x.Q.ReactivateAsset(ctx, rec.ID); err == nil {
					rec.Generation++
					rec.Status = "active"
					x.assets[assetKey("dns_record", value)] = rec
					if !quiet {
						x.event(ctx, "DNS_RECORD_ADDED", "low", &rec, "DNS record is back: "+value, nil, map[string]any{"host": host, "type": typ, "data": v}, src, "")
					}
				}
			}
			_ = x.Q.MarkAssetVerified(ctx, rec.ID)
			_ = x.Q.UpsertAssetSource(ctx, db.UpsertAssetSourceParams{AssetID: rec.ID, ToolID: p.tool, Provider: ""})
			_ = x.Q.UpsertRelationship(ctx, db.UpsertRelationshipParams{FromAssetID: asset.ID, ToAssetID: rec.ID, Type: "has_record"})
			x.count("records_seen", 1)
			switch typ {
			case "A", "AAAA":
				addr, _ := netip.ParseAddr(v)
				ip, _, err := x.ensureAsset(ctx, "ip_address", v, x.scope.ClassifyAddr(addr), nil, false)
				if err == nil {
					_ = x.Q.MarkAssetVerified(ctx, ip.ID)
					_ = x.Q.UpsertAssetSource(ctx, db.UpsertAssetSourceParams{AssetID: ip.ID, ToolID: p.tool, Provider: ""})
					_ = x.Q.UpsertRelationship(ctx, db.UpsertRelationshipParams{FromAssetID: asset.ID, ToAssetID: ip.ID, Type: "resolves_to"})
				}
			case "CNAME":
				// The alias target is recorded for context. If it is outside the authorized scope
				// (a CDN, a SaaS provider) it stays out of scope and is never resolved or scanned.
				sc := x.scope.ClassifyHost(v)
				tgt, isNewTarget, err := x.ensureAsset(ctx, typeOf(v), v, sc, nil, false)
				if err == nil {
					_ = x.Q.UpsertAssetSource(ctx, db.UpsertAssetSourceParams{AssetID: tgt.ID, ToolID: p.tool, Provider: "cname"})
					_ = x.Q.UpsertRelationship(ctx, db.UpsertRelationshipParams{FromAssetID: asset.ID, ToAssetID: tgt.ID, Type: "cname_to"})
					if isNewTarget && sc == scope.InScope {
						x.event(ctx, "ASSET_DISCOVERED", "medium", &tgt, "New subdomain "+v+" — alias target of "+host, nil,
							map[string]any{"type": tgt.Type, "value": v, "scope_status": sc}, src, "")
					}
				}
			}
		}
	}
	// The host is verified only now that its records are stored: a scan stopped in between leaves it
	// unverified, and the next one takes a first look at it again instead of announcing every record.
	if err := x.Q.MarkAssetVerified(ctx, asset.ID); err != nil {
		x.log.Error("could not mark asset verified", "error", err.Error())
	}
	observedIPs := keys(curIPs)
	// A stored record that a complete resolution no longer returns is counted as missing; it is
	// only removed after the configured number of consecutive misses.
	if completed {
		for value, s := range storedByValue {
			if observed[value] || s.Status != "active" {
				continue
			}
			n, err := x.Q.IncrementAssetMiss(ctx, s.ID)
			if err != nil {
				continue
			}
			if n >= x.threshold {
				if err := x.Q.DeactivateAsset(ctx, s.ID); err == nil {
					delete(x.assets, assetKey("dns_record", value))
					if !(cdnRotation && (strings.Contains(value, " A ") || strings.Contains(value, " AAAA "))) {
						x.event(ctx, "DNS_RECORD_REMOVED", "low", &s, "DNS record removed: "+value,
							map[string]any{"record": value}, nil, map[string]any{"module": p.module, "tool": p.tool, "missed_checks": n}, "")
					}
				}
			} else if strings.Contains(value, " A ") || strings.Contains(value, " AAAA ") {
				curIPs[value[strings.LastIndexByte(value, ' ')+1:]] = true // still counted until removal is confirmed
			}
		}
	} else {
		for ip := range prevIPs {
			curIPs[ip] = true
		}
	}
	// Where the name points right now, and whether those addresses belong to a CDN or WAF. After a
	// complete answer: what it returned (an address that is no longer returned is not probed while
	// its removal is being confirmed; it may belong to someone else). After an incomplete answer:
	// the addresses the host had as well, since the answer is no evidence that they are gone.
	storeIPs := observedIPs
	if !completed {
		storeIPs = keys(curIPs)
	}
	sort.Strings(storeIPs)
	if err := x.Q.UpsertHostAddresses(ctx, db.UpsertHostAddressesParams{AssetID: asset.ID, ProjectID: x.project.ID, Ips: storeIPs,
		CdnChecked: true, CdnName: truncate(cdnName, 60)}); err != nil {
		x.log.Error("could not store host addresses", "error", err.Error())
	} else {
		x.markResolved(asset.ID)
	}
	if cdnRotation && !hostFresh && len(prevIPs) > 0 && !sameSet(prevIPs, curIPs) {
		x.count("cdn_address_rotations", 1)
	} else if !hostFresh && len(prevIPs) > 0 && !sameSet(prevIPs, curIPs) {
		prev, cur := keys(prevIPs), keys(curIPs)
		sort.Strings(prev)
		sort.Strings(cur)
		var added, gone []string
		for _, ip := range cur {
			if !prevIPs[ip] {
				added = append(added, ip)
			}
		}
		for _, ip := range prev {
			if !curIPs[ip] {
				gone = append(gone, ip)
			}
		}
		summary := fmt.Sprintf("%s now resolves to %s (was %s)", host, strings.Join(cur, ", "), strings.Join(prev, ", "))
		switch {
		case len(gone) == 0:
			summary = fmt.Sprintf("%s also resolves to %s (until now: %s)", host, strings.Join(added, ", "), strings.Join(prev, ", "))
		case len(added) == 0:
			summary = fmt.Sprintf("%s no longer resolves to %s (now: %s)", host, strings.Join(gone, ", "), strings.Join(cur, ", "))
		}
		x.event(ctx, "IP_ADDRESS_CHANGED", "medium", &asset, summary,
			map[string]any{"addresses": prev}, map[string]any{"addresses": cur}, map[string]any{"module": p.module, "tool": p.tool},
			// With the scan in the key, a host that moves back and forth between the same addresses
			// is reported every time it moves, not only the first time.
			strings.Join(prev, ",")+">"+strings.Join(cur, ",")+"|"+x.scan.ID.String())
	}
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// runLiveness asks, for names that returned nothing, whether they authoritatively do not exist.
// Only that answer counts towards inactivity; silence, SERVFAIL, REFUSED and timeouts do not.
func (x *run) runLiveness(ctx context.Context, p *plan, unresolved []db.ListResolvableHostsRow) {
	byHost := map[string]db.ListResolvableHostsRow{}
	hosts := make([]string, 0, len(unresolved))
	for _, r := range unresolved {
		byHost[r.Value] = r
		hosts = append(hosts, r.Value)
	}
	gone := map[string]bool{}
	state, _ := x.runTool(ctx, p, func(dir string) (tools.Invocation, error) {
		return tools.DnsxNXDomainInvocation(x.Cfg.BinDir, dir, hosts, x.cfg["dnsx"])
	}, func(line []byte) bool {
		f, ok := tools.ParseDnsxLine(line)
		h := strings.TrimSuffix(strings.ToLower(f.Host), ".")
		if _, known := byHost[h]; !ok || !known || f.Status != "NXDOMAIN" {
			return false
		}
		x.mu.Lock()
		gone[h] = true
		x.mu.Unlock()
		return true
	})
	if state != "COMPLETED" {
		return // an incomplete check proves nothing
	}
	x.count("hosts_unanswered", len(hosts)-len(gone))
	for h := range gone {
		row := byHost[h]
		n, err := x.Q.IncrementAssetMiss(ctx, row.ID)
		if err != nil {
			continue
		}
		x.count("hosts_missing", 1)
		if n < x.threshold {
			continue
		}
		if err := x.Q.DeactivateAsset(ctx, row.ID); err != nil {
			continue
		}
		a := db.Asset{ID: row.ID, ProjectID: x.project.ID, Type: row.Type, Value: row.Value, Generation: row.Generation}
		delete(x.assets, assetKey(row.Type, row.Value))
		x.event(ctx, "ASSET_INACTIVE", "medium", &a,
			fmt.Sprintf("%s no longer exists in DNS (NXDOMAIN in %d consecutive checks)", h, n),
			map[string]any{"status": "active"}, map[string]any{"status": "inactive"},
			map[string]any{"module": p.module, "tool": p.tool, "missed_checks": n}, "")
		// Its records go with it; the host event already tells the story.
		// (Not cancelled with the scan: an inactive host must not keep active records.)
		bg := context.WithoutCancel(ctx)
		if recs, err := x.Q.ListDNSRecordsForHost(bg, db.ListDNSRecordsForHostParams{ProjectID: x.project.ID, Host: h}); err == nil {
			for _, r := range recs {
				if r.Status == "active" {
					_ = x.Q.DeactivateAsset(bg, r.ID)
				}
			}
		}
	}
}

func (x *run) outcome(ctx context.Context, plans []*plan, prepErr error) Outcome {
	bg := context.WithoutCancel(ctx)
	stats := map[string]any{"events": x.events, "warnings": x.warnings}
	for k, v := range x.counters {
		stats[k] = v
	}
	out := Outcome{Stats: stats}
	completed, failed := 0, 0
	for _, p := range plans {
		switch p.state {
		case "COMPLETED":
			completed++
		case "FAILED", "TIMED_OUT":
			failed++
			x.event(bg, "TOOL_FAILED", "medium", nil, fmt.Sprintf("%s (%s) did not complete: %s", p.tool, p.input, strings.ToLower(p.state)),
				nil, map[string]any{"tool": p.tool, "input": p.input, "state": p.state}, map[string]any{"module": p.module, "tool": p.tool}, p.id.String())
		}
	}
	cause := context.Cause(ctx)
	// Why the scan stopped comes first. Preparing a scan takes a while (it includes the TLD brute
	// force and many database calls), and a shutdown or a cancel during it surfaces as an error of
	// whatever call was running: that is an interrupted scan, not a failed one.
	switch {
	case errors.Is(cause, ErrShutdown):
		out.State = StateReleased
		return out
	case errors.Is(cause, ErrLeaseLost):
		out.State, out.Error = StateReleased, "lease lost"
		return out
	case errors.Is(cause, ErrUserCancelled):
		out.State, out.Error = "CANCELLED", "Cancelled by a user."
	case ctx.Err() != nil:
		out.State, out.Error = "TIMED_OUT", "The scan exceeded its time limit."
	case prepErr != nil:
		out.State, out.Error = "FAILED", prepErr.Error()
	case completed == 0:
		out.State, out.Error = "FAILED", "No tool completed successfully."
	case failed > 0 || len(x.warnings) > 0:
		out.State = "PARTIALLY_COMPLETED"
	default:
		out.State = "COMPLETED"
	}
	closeState := map[string]string{"CANCELLED": "CANCELLED", "TIMED_OUT": "TIMED_OUT"}[out.State]
	if closeState == "" {
		closeState = "SKIPPED"
	}
	_ = x.Q.CloseOpenToolExecutions(bg, db.CloseOpenToolExecutionsParams{State: closeState, Detail: "Not run: the scan ended first.", ScanID: x.scan.ID})
	switch out.State {
	case "COMPLETED", "PARTIALLY_COMPLETED":
		x.event(bg, "SCAN_COMPLETED", "info", nil, "Scan finished: "+strings.ToLower(strings.ReplaceAll(out.State, "_", " ")), nil, stats, nil, "done")
	case "FAILED", "TIMED_OUT":
		x.event(bg, "SCAN_FAILED", "high", nil, "Scan "+strings.ToLower(strings.ReplaceAll(out.State, "_", " "))+": "+out.Error, nil,
			map[string]any{"state": out.State, "error": out.Error}, nil, "done")
	}
	return out
}

// Finalize persists a scan's outcome and, in the same transaction, queues the notifications it
// produced (transactional outbox). It returns false if this worker no longer owns the scan.
func (r *Runner) Finalize(ctx context.Context, scan db.Scan, workerID string, out Outcome) (bool, error) {
	// Not cancelled with the scan or the worker, but not without an end either: a call on a dead
	// connection must come back so that the caller can try again.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	if out.State == StateReleased {
		n, err := r.Q.ReleaseScan(ctx, db.ReleaseScanParams{ID: scan.ID, WorkerID: workerID, Attempt: scan.Attempt})
		if n == 1 { // only the run that owns the scan may touch its steps
			_ = r.Q.CloseOpenToolExecutions(ctx, db.CloseOpenToolExecutionsParams{State: "CANCELLED", Detail: "Interrupted: the worker stopped. The scan will run again.", ScanID: scan.ID})
		}
		return n == 1, err
	}
	stats, _ := json.Marshal(out.Stats)
	tx, err := r.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	q := r.Q.WithTx(tx)
	n, err := q.FinishScan(ctx, db.FinishScanParams{State: out.State, Error: truncate(out.Error, 500), Stats: stats, ID: scan.ID, WorkerID: workerID, Attempt: scan.Attempt})
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	// The scan has ended. What becomes of the state saved before it depends on how.
	switch out.Recovery {
	case recoveryLost:
		// Nothing could be put back. The scan and the project say so; see scansnap.MarkLost.
		if err := scansnap.MarkLost(ctx, tx, scan.ID, scan.ProjectID); err != nil {
			return false, err
		}
		if err := scansnap.Drop(ctx, tx, scan.ID); err != nil {
			return false, err
		}
	case recoveryUnrestored, recoveryAbandon:
		// The run did not put the state back (it could not, or the scan was cancelled before it
		// ran again); it is done here, in this transaction. An error leaves the scan running:
		// Finalize is tried again, and after that the scheduler takes the scan over.
		lost, err := scansnap.Abandon(ctx, tx, scan.ID, scan.ProjectID)
		if err != nil {
			return false, fmt.Errorf("put back the state before the scan: %w", err)
		}
		if lost {
			out.Recovery = recoveryLost
			if err := scansnap.MarkLost(ctx, tx, scan.ID, scan.ProjectID); err != nil {
				return false, err
			}
		}
		// The restore removed this scan's events, the one that reports its failure among them.
		// (A cancelled scan has no such event.)
		if out.State == "FAILED" || out.State == "TIMED_OUT" {
			if err := scansnap.RecordFailure(ctx, tx, scan.ID, scan.ProjectID, out.State, out.Error); err != nil {
				return false, err
			}
		}
	default:
		// Decisions people made about alerts and findings of an interrupted run go to the alerts
		// and findings this run wrote in their place.
		carried, err := scansnap.Reattach(ctx, tx, scan.ID, scan.ProjectID)
		if err != nil {
			return false, err
		}
		if carried != (scansnap.Carried{}) {
			note, _ := json.Marshal(map[string]int{"closures_carried": carried.Closures, "closures_not_carried": carried.ClosuresDropped,
				"triage_carried": carried.Triage, "triage_not_carried": carried.TriageDropped})
			if _, err := tx.Exec(ctx, `UPDATE scans SET stats = stats || $2::jsonb WHERE id = $1`, scan.ID, note); err != nil {
				return false, err
			}
		}
		if err := scansnap.Drop(ctx, tx, scan.ID); err != nil {
			return false, err
		}
	}
	usable := (out.State == "COMPLETED" || out.State == "PARTIALLY_COMPLETED") && out.Recovery == ""
	if err := q.MarkProjectScanned(ctx, db.MarkProjectScannedParams{BaselineDone: usable, ID: scan.ProjectID}); err != nil {
		return false, err
	}
	project, err := q.GetProject(ctx, scan.ProjectID)
	if err != nil {
		return false, err
	}
	events, err := q.ListEvents(ctx, db.ListEventsParams{ProjectID: &scan.ProjectID, ScanID: &scan.ID, RowLimit: 5000})
	if err != nil {
		return false, err
	}
	channels, err := q.ListChannelsForProject(ctx, &scan.ProjectID)
	if err != nil {
		return false, err
	}
	// New subdomains are announced together with what the vulnerability check found on them.
	reports := map[uuid.UUID]notify.HostReport{}
	if int(project.MaxIntrusiveness) >= tools.Vuln && len(channels) > 0 {
		checked, err := q.ListVulnCheckedHosts(ctx, scan.ID)
		if err != nil {
			return false, err
		}
		vulns, err := q.ListScanVulnerabilities(ctx, scan.ID)
		if err != nil {
			return false, err
		}
		nucleiOn, err := q.ProjectToolOn(ctx, db.ProjectToolOnParams{ProjectID: scan.ProjectID, ToolID: "nuclei"})
		if err != nil {
			return false, err
		}
		isChecked := map[uuid.UUID]bool{}
		for _, id := range checked {
			isChecked[id] = true
		}
		for _, e := range events {
			if e.Type == "ASSET_DISCOVERED" && e.AssetID != nil {
				reports[*e.AssetID] = notify.HostReport{Checked: isChecked[*e.AssetID], Off: !nucleiOn}
			}
		}
		for _, v := range vulns {
			if rep, ok := reports[v.AssetID]; ok {
				rep.Findings = append(rep.Findings, fmt.Sprintf("[%s] %s — %s", v.Severity, v.Name, v.MatchedAt))
				reports[v.AssetID] = rep
			}
		}
	}
	// A name that was found but does not resolve has nothing to show yet: it is not announced, on any
	// channel. It is announced in the scan in which it first resolves.
	resolves := map[uuid.UUID]bool{}
	unresolvedName := func(id uuid.UUID) (bool, error) {
		if known, ok := resolves[id]; ok {
			return !known, nil
		}
		card, ok, err := notify.LoadAssetCard(ctx, q, id)
		if err != nil {
			return false, err
		}
		resolves[id] = !ok || card.IsAddress || len(card.IPs) > 0 // only hostnames can be "unresolved"
		return !resolves[id], nil
	}
	for _, ch := range channels {
		var matched []db.ListEventsRow
		for _, e := range events {
			if e.Baseline && !project.NotifyBaseline {
				continue
			}
			// A scan that could not go back to the state before it sends that it failed, and why.
			// The changes its interrupted run stored are incomplete and were compared with a state
			// that can no longer be vouched for: they stay on the scan's page and are not sent.
			if out.Recovery == recoveryLost && e.Type != "SCAN_FAILED" {
				continue
			}
			if !notify.Matches(ch.EventTypes, ch.MinSeverity, ch.VulnMinSeverity, e.Type, e.Severity) {
				continue
			}
			if e.Type == "ASSET_DISCOVERED" && e.AssetID != nil {
				unresolved, err := unresolvedName(*e.AssetID)
				if err != nil {
					return false, err
				}
				if unresolved {
					continue
				}
			}
			matched = append(matched, e)
		}
		if len(matched) == 0 {
			continue
		}
		// A Telegram channel announces each new host in a message of its own (a card with a Details
		// button); everything else, and whatever exceeds the cap, stays in the one digest per scan.
		chCfg := map[string]any{}
		_ = json.Unmarshal(ch.Config, &chCfg)
		digest := matched
		var cards []notify.AssetCard
		if notify.CardsEnabled(ch.Kind, chCfg) {
			// A card is sent for a host that resolves. A name that was found but does not resolve has
			// nothing to show yet: it stays in the digest, and gets its card in the scan in which it
			// first resolves (its "verified" event), if this channel has not sent one for it before.
			carded := map[uuid.UUID]bool{}
			wantsNew := notify.Matches(ch.EventTypes, ch.MinSeverity, ch.VulnMinSeverity, "ASSET_DISCOVERED", "medium")
			for i := len(events) - 1; i >= 0 && len(cards) < notify.MaxCardsPerScan; i-- { // oldest first
				e := events[i]
				if e.AssetID == nil || carded[*e.AssetID] || (e.Baseline && !project.NotifyBaseline) {
					continue
				}
				switch e.Type {
				case "ASSET_DISCOVERED":
					if !notify.Matches(ch.EventTypes, ch.MinSeverity, ch.VulnMinSeverity, e.Type, e.Severity) {
						continue
					}
				case "ASSET_VERIFIED":
					if !wantsNew || e.Baseline {
						continue
					}
					sent, err := q.AssetCardSent(ctx, db.AssetCardSentParams{ChannelID: ch.ID, AssetID: *e.AssetID})
					if err != nil {
						return false, err
					}
					if sent {
						continue
					}
				default:
					continue
				}
				card, ok, err := notify.LoadAssetCard(ctx, q, *e.AssetID)
				if err != nil {
					return false, err
				}
				if ok && len(card.IPs) > 0 {
					carded[*e.AssetID] = true
					cards = append(cards, card)
				}
			}
			// A host that was already known gets a message of its own too, for what changed on it in
			// this scan: a port opened or closed, a finding, another address, another HTTP status.
			changed := map[uuid.UUID][]db.ListEventsRow{}
			var changedOrder []uuid.UUID
			for i := len(matched) - 1; i >= 0; i-- { // oldest first
				e := matched[i]
				if e.AssetID == nil || carded[*e.AssetID] || (e.Baseline && !project.NotifyBaseline) || e.Type == "ASSET_DISCOVERED" || e.Type == "ASSET_VERIFIED" {
					continue
				}
				if _, seen := changed[*e.AssetID]; !seen {
					changedOrder = append(changedOrder, *e.AssetID)
				}
				changed[*e.AssetID] = append(changed[*e.AssetID], e)
			}
			updated := map[uuid.UUID]bool{}
			for _, id := range changedOrder {
				if len(cards) >= notify.MaxCardsPerScan {
					break
				}
				card, ok, err := notify.LoadAssetCard(ctx, q, id)
				if err != nil {
					return false, err
				}
				if !ok {
					continue // not a host (a DNS record, an address that is only an answer): the digest says it
				}
				for _, e := range changed[id] {
					card.Updates = append(card.Updates, e.Summary)
					if e.Type == "VHOST_FOUND" {
						card.FoundByVHost = true
					}
				}
				updated[id] = true
				cards = append(cards, card)
			}
			digest = nil
			for _, e := range matched {
				if e.AssetID != nil && carded[*e.AssetID] && (e.Type == "ASSET_DISCOVERED" || e.Type == "VULNERABILITY_FOUND" || e.Type == "ASSET_VERIFIED") {
					continue // the card says it
				}
				if e.AssetID != nil && updated[*e.AssetID] && e.Type != "ASSET_DISCOVERED" && e.Type != "ASSET_VERIFIED" {
					continue // the host's own message says it
				}
				digest = append(digest, e)
			}
		}
		now := time.Now().UTC()
		if len(digest) > 0 {
			body := notify.ScanDigest(project.Name, out.State, now, digest, reports)
			if len(cards) > 0 {
				body += fmt.Sprintf("\n\n%d host(s) follow as separate messages, each with buttons for its Nuclei and Nmap report.", len(cards))
			}
			if _, err := q.InsertScanDelivery(ctx, db.InsertScanDeliveryParams{ID: uuid.Must(uuid.NewV7()), ChannelID: ch.ID,
				ProjectID: &scan.ProjectID, ScanID: &scan.ID, EventCount: int32(len(digest)), Body: body}); err != nil {
				return false, err
			}
		}
		for i, card := range cards {
			// Spaced out so that they arrive in order, after the digest, within Telegram's per-chat pace.
			if _, err := q.InsertAssetDelivery(ctx, db.InsertAssetDeliveryParams{ID: uuid.Must(uuid.NewV7()), ChannelID: ch.ID,
				ProjectID: &scan.ProjectID, ScanID: &scan.ID, Body: card.Text(false, now), AssetID: uuid.MustParse(card.AssetID),
				SendAt: now.Add(time.Duration(i+1) * 1500 * time.Millisecond)}); err != nil {
				return false, err
			}
		}
	}
	return true, tx.Commit(ctx)
}

// runScreenshots asks the screenshot service for a picture of every in-scope host that answers HTTP.
// Hosts without a picture come first, then the oldest pictures; a host whose picture is still fresh is
// left alone. A page that cannot be photographed keeps its earlier picture and is not a scan failure.
func (x *run) runScreenshots(ctx context.Context, p *plan) {
	if err := x.Q.StartToolExecution(ctx, db.StartToolExecutionParams{ToolVersion: x.versions[p.tool], ID: p.id}); err != nil {
		x.log.Error("could not mark tool execution started", "error", err.Error())
	}
	fail := func(err error) { x.finish(ctx, p, "FAILED", tools.Result{ExitCode: -1, Err: err}, 0, 0, "") }
	rows, err := x.probeHosts(ctx) // in scope, verified, not on an internal address unless allowed
	if err != nil {
		fail(err)
		return
	}
	ages, err := x.Q.ListScreenshotAges(ctx, x.project.ID)
	if err != nil {
		fail(err)
		return
	}
	cfg := x.cfg["screenshot"]
	refresh := time.Duration(cfg.Int("refresh_days")) * 24 * time.Hour
	last := map[uuid.UUID]time.Time{}
	// A page that could not be photographed is tried again after a few hours rather than in every scan
	// or only when a picture would be due: failures are usually temporary.
	const retryFailed = 6 * time.Hour
	failedBefore := map[uuid.UUID]bool{}
	for _, a := range ages {
		t := a.TriedAt
		if a.HasImage && a.TakenAt != nil && a.TriedAt.Sub(*a.TakenAt) < time.Minute {
			t = *a.TakenAt
		} else {
			failedBefore[a.AssetID] = true // no picture yet, or the latest attempt failed
		}
		last[a.AssetID] = t
	}
	type job struct {
		row db.ListProbeHostsRow
		at  time.Time
	}
	var jobs []job
	fresh := 0
	for _, r := range rows {
		if r.HttpUp == nil || !*r.HttpUp || r.HttpUrl == "" {
			continue
		}
		at, known := last[r.ID]
		wait := refresh
		if failedBefore[r.ID] && (wait == 0 || wait > retryFailed) {
			wait = min(max(refresh, 0), retryFailed)
			if refresh == 0 {
				wait = 0
			}
		}
		if known && wait > 0 && time.Since(at) < wait {
			fresh++
			continue
		}
		jobs = append(jobs, job{r, at}) // zero time: never photographed, sorts first
	}
	sort.SliceStable(jobs, func(i, j int) bool { return jobs[i].at.Before(jobs[j].at) })
	left := 0
	if limit := max(1, cfg.Int("max_hosts")); len(jobs) > limit {
		left = len(jobs) - limit
		jobs = jobs[:limit]
	}
	if len(jobs) == 0 {
		detail := "No web page to photograph."
		if fresh > 0 {
			detail = fmt.Sprintf("Nothing to do: all %d pictures are still fresh.", fresh)
		}
		x.finish(ctx, p, "COMPLETED", tools.Result{}, 0, 0, detail)
		return
	}
	client := shots.Client{BaseURL: x.Cfg.ScreenshotURL}
	timeout := cfg.Int("timeout_seconds")
	var taken, failed atomic.Int32
	var firstErr atomic.Value
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	started := time.Now()
	for _, j := range jobs {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(r db.ListProbeHostsRow) {
			defer wg.Done()
			defer x.guard(nil)
			defer func() { <-sem }()
			sctx, cancel := context.WithTimeout(ctx, time.Duration(timeout+15)*time.Second)
			defer cancel()
			img, err := client.Shot(sctx, shots.Request{URL: r.HttpUrl, Width: 1280, Height: 800, TimeoutSeconds: timeout})
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				failed.Add(1)
				firstErr.CompareAndSwap(nil, r.Value+": "+err.Error())
				_ = x.Q.SetScreenshotError(ctx, db.SetScreenshotErrorParams{AssetID: r.ID, ProjectID: x.project.ID, Url: r.HttpUrl, Error: truncate(err.Error(), 200)})
				return
			}
			if err := x.Q.UpsertScreenshot(ctx, db.UpsertScreenshotParams{AssetID: r.ID, ProjectID: x.project.ID, Url: r.HttpUrl, Image: img,
				Bytes: int32(len(img)), ScanID: &x.scan.ID}); err != nil {
				failed.Add(1)
				x.log.Error("could not store a screenshot", "error", err.Error())
				return
			}
			taken.Add(1)
		}(j.row)
	}
	wg.Wait()
	detail := fmt.Sprintf("%d pictures taken", taken.Load())
	if n := failed.Load(); n > 0 {
		detail += fmt.Sprintf(", %d pages could not be photographed (first: %s)", n, truncate(fmt.Sprint(firstErr.Load()), 160))
	}
	if fresh > 0 {
		detail += fmt.Sprintf(", %d still fresh", fresh)
	}
	if left > 0 {
		detail += fmt.Sprintf(", %d left for the next scan (limit per scan)", left)
	}
	state, res := "COMPLETED", tools.Result{}
	switch {
	case ctx.Err() != nil:
		state, res = "CANCELLED", tools.Result{ExitCode: -1, Err: ctx.Err(), Cancelled: true}
	case taken.Load() == 0 && failed.Load() > 0:
		// Not one page could be photographed: the service or its browser is the likely cause.
		state, res = "FAILED", tools.Result{ExitCode: -1, Err: errors.New("no page could be photographed")}
	}
	x.log.Info("tool finished", "tool_id", p.tool, "module_id", p.module, "input", p.input, "state", state,
		"findings", taken.Load(), "rejected", failed.Load(), "duration_ms", time.Since(started).Milliseconds())
	x.finish(ctx, p, state, res, int(taken.Load()), int(failed.Load()), detail+".")
}

// ---------- the domains' own name servers ----------

// authFor returns the name servers to ask about host: those of the closest authorized domain above
// it whose servers were found and answer for the zone. Nil: use the configured resolvers.
func (x *run) authFor(host string) []string {
	best := ""
	for t := range x.auth {
		if (host == t || strings.HasSuffix(host, "."+t)) && len(t) > len(best) {
			best = t
		}
	}
	if best == "" {
		return nil
	}
	return x.auth[best]
}

// maxOwnServers bounds how many of a zone's name servers are used.
const maxOwnServers = 6

// runNameServers finds, for every authorized domain, the name servers of the zone it belongs to
// (what "dig NS example.com" shows), their addresses, and which of them really answer for the zone.
// The later DNS steps send each domain's queries to those servers. Nothing here is required for a
// scan to work: without usable name servers every query goes to the configured resolvers as before.
func (x *run) runNameServers(ctx context.Context, p *plan) {
	x.startExec(ctx, p)
	cfg := x.cfg["dnsx"]
	targets := x.scope.Hosts()
	// A subdomain target is usually not a zone of its own: look up the names above it too, up to the
	// registrable domain, and take the closest one that has name servers.
	chain := map[string][]string{}
	askSet := map[string]bool{}
	var ask []string
	for _, t := range targets {
		root := scope.RootDomain(t)
		for h := t; ; {
			chain[t] = append(chain[t], h)
			if !askSet[h] {
				askSet[h] = true
				ask = append(ask, h)
			}
			i := strings.IndexByte(h, '.')
			if h == root || i < 0 || len(h[i+1:]) < len(root) {
				break
			}
			h = h[i+1:]
		}
	}
	sort.Strings(ask)
	var m multi
	nsOf := map[string][]string{}
	state, res, found, rejected, _ := x.invoke(ctx, p, x.Cfg.ToolTimeout, func(dir string) (tools.Invocation, error) {
		return tools.DnsxLookupInvocation(x.Cfg.BinDir, dir, ask, cfg, "ns")
	}, func(line []byte) bool {
		f, ok := tools.ParseDnsxLine(line)
		if !ok {
			return false
		}
		h := strings.TrimSuffix(strings.ToLower(f.Host), ".")
		if !askSet[h] {
			return false
		}
		var names []string
		for _, v := range f.Records["NS"] {
			if n, err := scope.CanonicalHost(v); err == nil {
				names = append(names, n)
			}
		}
		if len(names) == 0 {
			return true // an ordinary answer: this name is not the top of a zone
		}
		sort.Strings(names)
		x.mu.Lock()
		nsOf[h] = names
		x.mu.Unlock()
		return true
	})
	_ = found
	m.add(state, res, rejected)
	zoneOf := map[string]string{}
	serverSet := map[string]bool{}
	for _, t := range targets {
		for _, h := range chain[t] {
			if len(nsOf[h]) > 0 {
				zoneOf[t] = h
				for _, n := range nsOf[h] {
					serverSet[n] = true
				}
				break
			}
		}
	}
	if state != "COMPLETED" || len(serverSet) == 0 {
		detail := ""
		if state == "COMPLETED" {
			detail = "No name servers were found for the authorized domains; the configured resolvers are used."
		}
		x.finish(ctx, p, state, m.res, 0, m.rejected, detail)
		return
	}
	servers := keys(serverSet)
	addrOf := map[string][]string{}
	state, res, _, rejected, _ = x.invoke(ctx, p, x.Cfg.ToolTimeout, func(dir string) (tools.Invocation, error) {
		return tools.DnsxLookupInvocation(x.Cfg.BinDir, dir, servers, cfg, "a")
	}, func(line []byte) bool {
		f, ok := tools.ParseDnsxLine(line)
		if !ok {
			return false
		}
		h := strings.TrimSuffix(strings.ToLower(f.Host), ".")
		if !serverSet[h] {
			return false
		}
		var addrs []string
		for _, v := range f.Records["A"] {
			if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil && a.Unmap().Is4() {
				addrs = append(addrs, a.Unmap().String())
			}
		}
		sort.Strings(addrs)
		x.mu.Lock()
		addrOf[h] = addrs
		x.mu.Unlock()
		return len(addrs) > 0
	})
	m.add(state, res, rejected)
	if state != "COMPLETED" {
		x.finish(ctx, p, m.final(), m.res, 0, m.rejected, "")
		return
	}
	// Which of the listed servers really answer for the zone? The addresses come from DNS data, so
	// they are also held to the rule for every other probe: no internal address unless allowed.
	port := x.Cfg.NameServerPort
	if port == 0 {
		port = 53
	}
	type check struct{ zone, ip string }
	var checks []check
	seenCheck := map[check]bool{}
	internal, excludedNS := 0, 0
	for _, zone := range keys(setOfValues(zoneOf)) {
		for _, n := range nsOf[zone] {
			for _, ip := range addrOf[n] {
				c := check{zone, ip}
				if seenCheck[c] {
					continue
				}
				seenCheck[c] = true
				if internalAddr(ip) && !x.Cfg.AllowInternalProbe {
					internal++
					continue
				}
				// Nor an address the project excluded: every later query of the scan would go there.
				if a, err := netip.ParseAddr(ip); err == nil && x.scope.ClassifyAddr(a) == scope.Excluded {
					excludedNS++
					continue
				}
				checks = append(checks, c)
			}
		}
	}
	good := map[string][]string{}
	var gmu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, c := range checks {
		wg.Add(1)
		sem <- struct{}{}
		go func(c check) {
			defer wg.Done()
			defer x.guard(nil)
			defer func() { <-sem }()
			if tools.AnswersForZone(ctx, net.JoinHostPort(c.ip, fmt.Sprint(port)), c.zone, 3*time.Second) {
				gmu.Lock()
				good[c.zone] = append(good[c.zone], c.ip)
				gmu.Unlock()
			}
		}(c)
	}
	wg.Wait()
	if ctx.Err() != nil {
		x.finish(ctx, p, "CANCELLED", tools.Result{ExitCode: -1, Err: ctx.Err(), Cancelled: true}, 0, m.rejected, "")
		return
	}
	var parts []string
	used := 0
	for _, zone := range keys(setOfValues(zoneOf)) {
		ips := good[zone]
		sort.Strings(ips)
		if len(ips) > maxOwnServers {
			ips = ips[:maxOwnServers]
		}
		if len(ips) == 0 {
			parts = append(parts, zone+": none of its name servers answered for it")
			continue
		}
		used++
		for i, ip := range ips {
			if port != 53 {
				ips[i] = net.JoinHostPort(ip, fmt.Sprint(port))
			}
		}
		good[zone] = ips
		parts = append(parts, fmt.Sprintf("%s: %d (%s)", zone, len(ips), strings.Join(nsOf[zone], ", ")))
	}
	for _, t := range targets {
		if ips := good[zoneOf[t]]; zoneOf[t] != "" && len(ips) > 0 {
			x.auth[t] = ips
		}
	}
	x.count("zones_with_own_name_servers", used)
	detail := "Name servers that answer for their zone — " + strings.Join(parts, "; ") + "."
	if internal > 0 {
		detail += fmt.Sprintf(" %d address(es) are internal and were not used.", internal)
	}
	if excludedNS > 0 {
		detail += fmt.Sprintf(" %d address(es) are in the project's exclusions and were not used.", excludedNS)
	}
	if used == 0 {
		detail += " The configured resolvers are used."
	}
	x.finish(ctx, p, "COMPLETED", m.res, used, m.rejected, detail)
}

func setOfValues(m map[string]string) map[string]bool {
	out := map[string]bool{}
	for _, v := range m {
		if v != "" {
			out[v] = true
		}
	}
	return out
}

// resolve collects the DNS records of hosts for plan p, in up to two rounds. Names under a domain
// whose own name servers are known are asked there first. Such a server answers only for its own
// zone: for an alias that leaves the zone it returns the alias without addresses, and for a part of
// the zone that is delegated elsewhere it returns nothing. So every name that came back without an
// address, or not at all, is then asked at the configured resolvers, together with the names of
// domains whose name servers are not known, and the two answers are combined.
//
// It returns the answers by hostname, the hostnames whose answer may be incomplete (the first round
// answered in part and the second did not answer), and how many names got a first-hand answer.
func (x *run) resolve(ctx context.Context, p *plan, hosts []string, m *multi) (map[string]tools.Finding, map[string]bool, int) {
	collect := func(into map[string]tools.Finding, asked map[string]bool) func([]byte) bool {
		return func(line []byte) bool {
			f, ok := tools.ParseDnsxLine(line)
			if !ok {
				return false
			}
			h := strings.TrimSuffix(strings.ToLower(f.Host), ".")
			if !asked[h] || len(f.Records) == 0 {
				return false
			}
			x.mu.Lock()
			into[h] = f
			x.mu.Unlock()
			return true
		}
	}
	setOf := func(hs []string) map[string]bool {
		out := make(map[string]bool, len(hs))
		for _, h := range hs {
			out[h] = true
		}
		return out
	}
	groups := map[string][]string{}
	servers := map[string][]string{}
	var rest []string
	for _, h := range hosts {
		ns := x.authFor(h)
		if len(ns) == 0 {
			rest = append(rest, h)
			continue
		}
		k := strings.Join(ns, ",")
		groups[k] = append(groups[k], h)
		servers[k] = ns
	}
	first := map[string]tools.Finding{}
	inPart := map[string]bool{}
	groupKeys := make([]string, 0, len(groups))
	for k := range groups {
		groupKeys = append(groupKeys, k)
	}
	sort.Strings(groupKeys)
	for _, k := range groupKeys {
		hs := groups[k]
		got := map[string]tools.Finding{}
		state, res, _, rejected, _ := x.invoke(ctx, p, x.Cfg.ToolTimeout, func(dir string) (tools.Invocation, error) {
			return tools.DnsxRecordsInvocation(x.Cfg.BinDir, dir, hs, tools.WithResolvers(x.cfg["dnsx"], servers[k]))
		}, collect(got, setOf(hs)))
		m.add(state, res, rejected)
		for _, h := range hs {
			f, ok := got[h]
			if ok {
				first[h] = f
			}
			if !ok || (len(f.Records["A"]) == 0 && len(f.Records["AAAA"]) == 0) {
				rest = append(rest, h)
				inPart[h] = ok
			}
		}
	}
	second := map[string]tools.Finding{}
	if len(rest) > 0 {
		state, res, _, rejected, _ := x.invoke(ctx, p, x.Cfg.ToolTimeout, func(dir string) (tools.Invocation, error) {
			return tools.DnsxRecordsInvocation(x.Cfg.BinDir, dir, rest, x.cfg["dnsx"])
		}, collect(second, setOf(rest)))
		m.add(state, res, rejected)
	}
	results := map[string]tools.Finding{}
	partial := map[string]bool{}
	for _, h := range hosts {
		f1, ok1 := first[h]
		f2, ok2 := second[h]
		switch {
		case ok1 && ok2:
			results[h] = tools.MergeFindings(f1, f2)
		case ok1:
			results[h] = f1
			partial[h] = inPart[h]
		case ok2:
			results[h] = f2
		}
	}
	return results, partial, len(first)
}

// ---------- virtual hosts (intrusiveness level 2) ----------

type vhostTarget struct {
	ep    vhost.Endpoint
	rank  int
	seeds map[string]bool
}

// webEndpoint turns a web address the HTTP probe found on host into an endpoint at ip, with a rank:
// HTTPS on 443 is the best place to look for other sites, then HTTP on 80, then other ports.
func webEndpoint(raw, host, ip string) (vhost.Endpoint, int, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !strings.EqualFold(u.Hostname(), host) {
		return vhost.Endpoint{}, 0, false
	}
	tlsOn := u.Scheme == "https"
	port := 80
	if tlsOn {
		port = 443
	}
	if ps := u.Port(); ps != "" {
		n := 0
		if _, err := fmt.Sscanf(ps, "%d", &n); err != nil || n < 1 || n > 65535 {
			return vhost.Endpoint{}, 0, false
		}
		port = n
	}
	rank := 3
	switch {
	case tlsOn && port == 443:
		rank = 0
	case !tlsOn && port == 80:
		rank = 1
	case tlsOn:
		rank = 2
	}
	return vhost.Endpoint{IP: ip, Port: port, TLS: tlsOn}, rank, true
}

// runVHosts looks for sites that the project's own web servers serve under a name DNS does not point
// at them. It only contacts addresses that verified, in-scope hostnames resolve to and that are not
// behind a CDN or WAF (probeHosts has already left out internal addresses), and it only sends names
// that are in the project's scope.
func (x *run) runVHosts(ctx context.Context, p *plan) {
	x.startExec(ctx, p)
	started := time.Now()
	fail := func(err error) { x.finish(ctx, p, "FAILED", tools.Result{ExitCode: -1, Err: err}, 0, 0, "") }
	cfg := x.cfg["vhost"]
	rows, err := x.probeHosts(ctx)
	if err != nil {
		fail(err)
		return
	}
	aliases, err := x.Q.ListThirdPartyAliases(ctx, x.project.ID)
	if err != nil {
		fail(err)
		return
	}
	thirdParty := map[uuid.UUID]bool{}
	for _, a := range aliases {
		thirdParty[a.AssetID] = true
	}
	names, err := x.Q.ListVHostNames(ctx, x.project.ID)
	if err != nil {
		fail(err)
		return
	}
	seeds := x.scope.Seeds()
	byIP := map[string]*vhostTarget{}
	var order []string
	for _, r := range rows {
		// Behind a CDN the address is the provider's; an alias of a third party's name is served by
		// that third party. Neither is the project's own server.
		if r.CdnName != "" || r.HttpUp == nil || !*r.HttpUp || thirdParty[r.ID] {
			continue
		}
		var endpoints []httpEndpoint
		_ = json.Unmarshal(r.HttpEndpoints, &endpoints)
		urls := []string{r.HttpUrl}
		for _, e := range endpoints {
			urls = append(urls, e.URL)
		}
		for _, ip := range r.Ips {
			t := byIP[ip]
			if t == nil {
				t = &vhostTarget{rank: 99, seeds: map[string]bool{}}
				byIP[ip] = t
				order = append(order, ip)
			}
			if s := seedOf(r.Value, seeds); s != "" {
				t.seeds[s] = true
			}
			for _, u := range urls {
				if ep, rank, ok := webEndpoint(u, r.Value, ip); ok && (rank < t.rank || (rank == t.rank && ep.Port < t.ep.Port)) {
					t.ep, t.rank = ep, rank
				}
			}
		}
	}
	var targets []*vhostTarget
	for _, ip := range order {
		if t := byIP[ip]; t.rank < 99 {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		x.finish(ctx, p, "COMPLETED", tools.Result{}, 0, 0, "No address to check: no web server of this project answers outside a CDN/WAF.")
		return
	}
	left := 0
	if limit := max(1, cfg.Int("max_addresses")); len(targets) > limit {
		mrand.Shuffle(len(targets), func(i, j int) { targets[i], targets[j] = targets[j], targets[i] })
		left = len(targets) - limit
		targets = targets[:limit]
	}
	known := map[string]db.ListVHostNamesRow{}
	for _, n := range names {
		known[n.Value] = n
	}
	var words []string
	if cfg.Bool("use_wordlist") {
		words = tools.BruteWords(x.bruteCfg)
	}
	zoneOf := func(h string) string {
		if s := seedOf(h, seeds); s != "" {
			return s
		}
		return scope.RootDomain(h)
	}
	candidates := func(t *vhostTarget) []vhost.Candidate {
		var out []vhost.Candidate
		for _, n := range names {
			live := n.Status == "active" && n.Verification == "verified"
			here := false
			for _, ip := range n.Ips {
				here = here || ip == t.ep.IP
			}
			if live && here {
				continue // DNS already points this name here: nothing hidden about it
			}
			out = append(out, vhost.Candidate{Host: n.Value, Zone: zoneOf(n.Value)})
		}
		for _, s := range keys(t.seeds) {
			for _, w := range words {
				h := w + "." + s
				if _, is := known[h]; is {
					continue
				}
				if c, err := scope.CanonicalHost(h); err != nil || c != h || x.scope.ClassifyHost(h) != scope.InScope {
					continue
				}
				out = append(out, vhost.Candidate{Host: h, Zone: s, Guess: true})
			}
		}
		if len(out) > tools.MaxVHostCandidates {
			out = out[:tools.MaxVHostCandidates]
		}
		return out
	}

	limiter := rate.NewLimiter(rate.Limit(max(1, cfg.Int("rate_limit"))), 1)
	tctx, cancel := context.WithTimeout(ctx, time.Duration(max(1, cfg.Int("max_minutes")))*time.Minute)
	defer cancel()
	opt := vhost.Options{Timeout: time.Duration(cfg.Int("timeout_seconds")) * time.Second, Threads: cfg.Int("threads"),
		Wait: func(c context.Context) error {
			r := limiter.Reserve()
			t := time.NewTimer(r.Delay())
			defer t.Stop()
			select {
			case <-t.C:
				return nil
			case <-c.Done():
				r.Cancel()
				return c.Err()
			}
		}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var checked, unreachable, cut, stopped, flooded, silent, requests, hidden, origin int
	var perAddress []string
	var stopReason string
	var addresses []string
	sem := make(chan struct{}, 4)
	for _, t := range targets {
		addresses = append(addresses, t.ep.IP+":"+fmt.Sprint(t.ep.Port))
		wg.Add(1)
		sem <- struct{}{}
		go func(t *vhostTarget) {
			defer wg.Done()
			defer x.guard(nil)
			defer func() { <-sem }()
			if tctx.Err() != nil {
				mu.Lock()
				cut++
				mu.Unlock()
				return
			}
			cands := candidates(t)
			res, err := vhost.Scan(tctx, t.ep, cands, opt)
			mu.Lock()
			defer mu.Unlock()
			requests += res.Requests
			// One line per address, so that what happened at a given server can be read afterwards.
			outcome := "checked"
			switch {
			case err != nil:
				outcome = "did not answer: " + truncate(err.Error(), 120)
			case res.Stopped != "":
				outcome = "stopped: " + res.Stopped
			}
			if res.Silent {
				outcome += "; drops unknown names"
			}
			if res.Flooded {
				outcome += "; guesses discarded"
			}
			if len(res.Unstable) > 0 {
				outcome += "; no stable reference for " + strings.Join(res.Unstable, ", ")
			}
			perAddress = append(perAddress, fmt.Sprintf("%s — %s; %d of %d names answered, %d found", t.ep.String(), outcome, res.Tested, len(cands), len(res.Hits)))
			x.log.Info("virtual host check of one address", "endpoint", t.ep.String(), "outcome", outcome, "names", len(cands), "answered", res.Tested,
				"failed", res.Errors, "requests", res.Requests, "found", len(res.Hits))
			if err != nil {
				unreachable++
				return
			}
			for _, h := range res.Hits {
				switch x.recordVHost(ctx, p, t.ep, h, known) {
				case "hidden":
					hidden++
				case "origin":
					origin++
				}
			}
			if res.Flooded {
				flooded++
			}
			if res.Silent {
				silent++
			}
			switch {
			case res.Stopped == "":
				checked++
				// A complete look at this address: what it no longer answers for is removed.
				_, _ = x.Q.DeleteStaleVHostsAt(ctx, db.DeleteStaleVHostsAtParams{ProjectID: x.project.ID, Ip: t.ep.IP, Port: int32(t.ep.Port), ScanID: &x.scan.ID})
			case tctx.Err() != nil:
				cut++
			default:
				stopped++
				stopReason = res.Stopped
			}
		}(t)
	}
	wg.Wait()
	if ctx.Err() == nil && left == 0 && cut == 0 {
		// Every address of the project was looked at: results at addresses that are no longer its
		// web servers are removed.
		_, _ = x.Q.DeleteVHostsNotAt(ctx, db.DeleteVHostsNotAtParams{ProjectID: x.project.ID, Addresses: addresses})
	}
	found := hidden + origin
	x.count("vhost_addresses_checked", checked)
	x.count("vhosts_found", found)
	detail := fmt.Sprintf("%d address(es) checked with %d requests: %d hidden site(s), %d name(s) served directly although DNS points elsewhere", checked, requests, hidden, origin)
	if unreachable > 0 {
		detail += fmt.Sprintf("; %d did not answer", unreachable)
	}
	if silent > 0 {
		detail += fmt.Sprintf("; %d drop(s) requests for names they do not know, so every name that was answered there counts", silent)
	}
	if stopped > 0 {
		detail += fmt.Sprintf("; %d given up (%s)", stopped, stopReason)
	}
	if flooded > 0 {
		detail += fmt.Sprintf("; on %d the guessed names were discarded because too many of them looked like sites", flooded)
	}
	if cut > 0 {
		detail += fmt.Sprintf("; %d not finished within the time limit", cut)
	}
	if left > 0 {
		detail += fmt.Sprintf("; %d left for a later scan (limit per scan)", left)
	}
	detail += "."
	if len(perAddress) > 0 {
		sort.Strings(perAddress)
		shown := perAddress
		if len(shown) > 12 {
			shown = shown[:12]
		}
		detail += " Per address: " + strings.Join(shown, " | ")
		if more := len(perAddress) - len(shown); more > 0 {
			detail += fmt.Sprintf(" | … and %d more", more)
		}
	}
	state, res := "COMPLETED", tools.Result{}
	if ctx.Err() != nil {
		state, res = "CANCELLED", tools.Result{ExitCode: -1, Err: ctx.Err(), Cancelled: true}
	}
	x.log.Info("tool finished", "tool_id", p.tool, "module_id", p.module, "input", p.input, "state", state,
		"findings", found, "rejected", unreachable, "duration_ms", time.Since(started).Milliseconds())
	x.finish(ctx, p, state, res, found, unreachable, detail)
}

// recordVHost stores one virtual host and reports it once. It returns the kind: "hidden" when the
// name does not resolve, "origin" when it resolves to other addresses. Callers serialise calls.
func (x *run) recordVHost(ctx context.Context, p *plan, ep vhost.Endpoint, h vhost.Hit, known map[string]db.ListVHostNamesRow) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	var asset db.Asset
	kind := "hidden"
	var elsewhere []string
	if n, ok := known[h.Host]; ok {
		asset = db.Asset{ID: n.ID, ProjectID: x.project.ID, Type: n.Type, Value: n.Value, Generation: n.Generation}
		if n.Status == "active" && n.Verification == "verified" && len(n.Ips) > 0 {
			kind, elsewhere = "origin", n.Ips
		}
	} else {
		a, _, err := x.ensureAsset(ctx, typeOf(h.Host), h.Host, scope.InScope, nil, false)
		if err != nil {
			x.log.Error("could not store asset", "error", err.Error())
			return ""
		}
		asset = a
		if seed := seedOf(h.Host, x.scope.Seeds()); seed != "" && seed != h.Host {
			if rootAsset, ok := x.assets[assetKey(typeOf(seed), seed)]; ok {
				_ = x.Q.UpsertRelationship(ctx, db.UpsertRelationshipParams{FromAssetID: a.ID, ToAssetID: rootAsset.ID, Type: "subdomain_of"})
			}
		}
	}
	_ = x.Q.UpsertAssetSource(ctx, db.UpsertAssetSourceParams{AssetID: asset.ID, ToolID: p.tool, Provider: ""})
	addr := net.JoinHostPort(ep.IP, fmt.Sprint(ep.Port))
	x.observe(ctx, p, asset, map[string]any{"address": addr, "scheme": ep.Scheme(), "kind": kind, "status": h.Status, "title": truncate(h.Title, 200)})
	if err := x.Q.UpsertVHost(ctx, db.UpsertVHostParams{ID: uuid.Must(uuid.NewV7()), ProjectID: x.project.ID, AssetID: asset.ID, Ip: ep.IP,
		Port: int32(ep.Port), Scheme: ep.Scheme(), Kind: kind, Status: int32(h.Status), Title: truncate(h.Title, 200), Bytes: int32(h.Bytes),
		ScanID: &x.scan.ID}); err != nil {
		x.log.Error("could not store a virtual host", "error", err.Error())
		return ""
	}
	summary := fmt.Sprintf("Found by the virtual host scan — hidden site: %s is served by %s (HTTP %d) but does not resolve in DNS", h.Host, addr, h.Status)
	if kind == "origin" {
		summary = fmt.Sprintf("Found by the virtual host scan — %s is also served directly by %s (HTTP %d), although DNS points it at %s", h.Host, addr, h.Status, strings.Join(elsewhere, ", "))
	}
	x.event(ctx, "VHOST_FOUND", "medium", &asset, summary, nil,
		map[string]any{"host": h.Host, "address": addr, "scheme": ep.Scheme(), "kind": kind, "status": h.Status, "title": truncate(h.Title, 200)},
		map[string]any{"module": p.module, "tool": p.tool}, addr)
	return kind
}

// ---------- active probing (intrusiveness level 2) ----------

var cgnatRange = netip.MustParsePrefix("100.64.0.0/10")

func internalAddr(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return true
	}
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() || cgnatRange.Contains(a)
}

// probeHosts returns the hostnames that may be actively probed: in scope, verified, active, and not
// pointing at an internal address (an external-attack-surface tool must not scan the network it
// runs in unless the operator explicitly allows it).
// markResolved records that a host's addresses were looked up in this scan (see resolvedNow).
func (x *run) markResolved(id uuid.UUID) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.resolvedNow == nil {
		x.resolvedNow = map[uuid.UUID]bool{}
	}
	x.resolvedNow[id] = true
}

func (x *run) wasResolved(id uuid.UUID) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.resolvedNow[id]
}

func (x *run) probeHosts(ctx context.Context) ([]db.ListProbeHostsRow, error) {
	rows, err := x.Q.ListProbeHosts(ctx, x.project.ID)
	if err != nil {
		return nil, err
	}
	out := rows[:0]
	for _, r := range rows {
		if r.Type == "ip_address" {
			// An address is probed on its own only when it is itself an authorized target.
			if a, err := netip.ParseAddr(r.Value); err != nil || x.scope.ClassifyAddr(a) != scope.InScope {
				continue
			}
		} else if x.scope.ClassifyHost(r.Value) != scope.InScope {
			continue
		} else if !x.wasResolved(r.ID) {
			// Its addresses are those of an earlier scan, and may belong to someone else by now.
			_ = x.Q.SetHostPortsSkipped(ctx, db.SetHostPortsSkippedParams{Reason: "did not resolve in this scan", AssetID: r.ID})
			x.count("probe_skipped_not_resolved", 1)
			continue
		}
		// An address or range in the project's exclusions must never be touched, whatever name
		// points at it: a hostname that resolves there is not probed, by address or by name.
		internal, excluded := false, false
		for _, ip := range r.Ips {
			internal = internal || internalAddr(ip)
			if a, err := netip.ParseAddr(ip); err == nil && x.scope.ClassifyAddr(a) == scope.Excluded {
				excluded = true
			}
		}
		if excluded && r.Type != "ip_address" {
			_ = x.Q.SetHostPortsSkipped(ctx, db.SetHostPortsSkippedParams{Reason: "resolves to an address in the project's exclusions", AssetID: r.ID})
			x.count("probe_skipped_excluded_address", 1)
			continue
		}
		if internal && !x.Cfg.AllowInternalProbe {
			_ = x.Q.SetHostPortsSkipped(ctx, db.SetHostPortsSkippedParams{Reason: "resolves to an internal address", AssetID: r.ID})
			x.count("probe_skipped_internal", 1)
			continue
		}
		out = append(out, r)
	}
	if limit := x.Cfg.MaxHostsPerScan; limit > 0 && len(out) > limit {
		x.warn("%d hosts qualify for probing but only %d are probed per scan (limit)", len(out), limit)
		out = out[:limit]
	}
	return out, nil
}

// runPorts scans the open TCP ports of hosts that are not behind a CDN or WAF.
func (x *run) runPorts(ctx context.Context, p *plan) {
	rows, err := x.probeHosts(ctx)
	if err != nil {
		x.finish(ctx, p, "FAILED", tools.Result{ExitCode: -1, Err: err}, 0, 0, "")
		return
	}
	byHost := map[string]db.ListProbeHostsRow{}
	byIP := map[string][]string{}
	var targets, addrs []string
	hadPorts := false
	for _, r := range rows {
		if r.CdnName != "" {
			_ = x.Q.SetHostPortsSkipped(ctx, db.SetHostPortsSkippedParams{Reason: "behind " + r.CdnName + " (CDN/WAF)", AssetID: r.ID})
			x.count("ports_skipped_cdn", 1)
			continue
		}
		byHost[r.Value] = r
		targets = append(targets, r.Value)
		hadPorts = hadPorts || len(r.Ports) > 0
		for _, ip := range r.Ips {
			if len(byIP[ip]) == 0 {
				addrs = append(addrs, ip) // each address is scanned once, however many names share it
			}
			byIP[ip] = append(byIP[ip], r.Value)
		}
	}
	// The members of authorized ranges that are not hosts yet are scanned as well: whatever answers
	// becomes a host afterwards.
	sweep := map[string]bool{}
	for _, ip := range x.ipRanged {
		if len(byIP[ip]) == 0 && !sweep[ip] {
			sweep[ip] = true
			addrs = append(addrs, ip)
		}
	}
	if len(addrs) == 0 {
		x.finish(ctx, p, "COMPLETED", tools.Result{}, 0, 0, "No host to scan: every verified host is behind a CDN/WAF or on an internal address.")
		return
	}
	found := map[string]map[int32]bool{}
	sweepFound := map[string]map[int32]bool{}
	state, _ := x.runTool(ctx, p, func(dir string) (tools.Invocation, error) {
		return tools.NaabuInvocation(x.Cfg.BinDir, dir, addrs, x.cfg["naabu"])
	}, func(line []byte) bool {
		f, ok := tools.ParseNaabuLine(line)
		if !ok {
			return false
		}
		ip := f.IP
		if ip == "" {
			ip = f.Host
		}
		if a, err := netip.ParseAddr(ip); err == nil {
			ip = a.Unmap().String()
		}
		hosts := byIP[ip]
		if len(hosts) == 0 && sweep[ip] {
			x.mu.Lock()
			if sweepFound[ip] == nil {
				sweepFound[ip] = map[int32]bool{}
			}
			sweepFound[ip][int32(f.Port)] = true
			x.mu.Unlock()
			return true
		}
		if len(hosts) == 0 {
			return false // the tool reported something it was not asked about
		}
		x.mu.Lock()
		for _, h := range hosts {
			if found[h] == nil {
				found[h] = map[int32]bool{}
			}
			found[h][int32(f.Port)] = true
		}
		x.mu.Unlock()
		return true
	})
	if state != "COMPLETED" {
		return // an incomplete scan says nothing about which ports are closed
	}
	if len(found) == 0 && hadPorts {
		x.warn("the port scan found no open port on any host although ports were open before; treated as a scanner failure, nothing was changed")
		return
	}
	// Addresses of a range that answered: each becomes a host with the ports that are open on it.
	for _, ip := range keysOf(sweepFound) {
		ports := make([]int32, 0, len(sweepFound[ip]))
		for port := range sweepFound[ip] {
			ports = append(ports, port)
		}
		sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
		a, err := x.addressHost(ctx, ip, p.tool, false)
		if err != nil {
			x.log.Error("could not store an address", "error", err.Error())
			continue
		}
		if err := x.Q.SetHostPorts(ctx, db.SetHostPortsParams{Ports: ports, Services: tools.Services(nil, "", ports), PortMisses: []byte("{}"), AssetID: a.ID}); err != nil {
			x.log.Error("could not store open ports", "error", err.Error())
		}
		list := make([]string, len(ports))
		for i, port := range ports {
			list[i] = fmt.Sprint(port)
		}
		x.event(ctx, "ASSET_DISCOVERED", "medium", &a, fmt.Sprintf("New host %s — answers on port %s", ip, strings.Join(list, ", ")), nil,
			map[string]any{"type": a.Type, "value": ip, "scope_status": scope.InScope, "ports": ports}, map[string]any{"module": p.module, "tool": p.tool}, "")
		x.count("address_hosts_found", 1)
		x.count("open_ports", len(ports))
	}
	if len(sweep) > 0 {
		x.count("addresses_swept", len(sweep))
	}
	for _, host := range targets {
		r := byHost[host]
		ports := make([]int32, 0, len(found[host]))
		for port := range found[host] {
			ports = append(ports, port)
		}
		sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
		// A port that was open and was not found this time is not closed yet: one scan that misses
		// it may only mean that the host was unreachable or blocked the scanner for a while. It stays
		// in the list, with a count, until the project's number of scans in a row has missed it; only
		// then is it reported as closed. See confirmedClosed.
		misses := map[string]int{}
		if r.PortsCheckedAt != nil { // not the first look at this host: report what changed
			a := db.Asset{ID: r.ID, Generation: r.Generation, Type: r.Type, Value: r.Value}
			prev := map[int32]bool{}
			for _, port := range r.Ports {
				prev[port] = true
			}
			src := map[string]any{"module": p.module, "tool": p.tool}
			closed, kept, counts := confirmedClosed(r.Ports, found[host], r.PortMisses, int(x.threshold))
			misses = counts
			seen := append([]int32(nil), ports...)
			ports = append(ports, kept...)
			sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
			for _, port := range seen {
				if !prev[port] {
					x.portOpened = append(x.portOpened, openedPort{asset: a, host: host, port: port, before: r.Ports, after: ports, source: src})
				}
			}
			for _, port := range closed {
				summary := fmt.Sprintf("Port %d is no longer open on %s", port, host)
				if x.threshold > 1 {
					summary += fmt.Sprintf(" (not found by %d scans in a row)", x.threshold)
				}
				x.event(ctx, "PORT_CLOSED", "low", &a, summary,
					map[string]any{"ports": r.Ports}, map[string]any{"ports": ports}, src, fmt.Sprintf("%d|%s", port, x.scan.ID))
			}
			x.count("ports_missed_unconfirmed", len(kept))
		}
		rawMisses, _ := json.Marshal(misses)
		if err := x.Q.SetHostPorts(ctx, db.SetHostPortsParams{Ports: ports, Services: tools.Services(r.Tech, "", ports), PortMisses: rawMisses, AssetID: r.ID}); err != nil {
			x.log.Error("could not store open ports", "error", err.Error())
		}
		x.count("open_ports", len(ports))
	}
	x.count("hosts_port_scanned", len(targets))
}

// confirmedClosed decides what to do with the ports that were open before (prev) and were not found
// by this scan (found holds what was). misses is the stored count per port; threshold is how many
// scans in a row must miss a port before it counts as closed. It returns the ports to report as
// closed now, the ports to keep in the list for the time being, and the new counts.
func confirmedClosed(prev []int32, found map[int32]bool, misses []byte, threshold int) (closed, kept []int32, counts map[string]int) {
	before := map[string]int{}
	_ = json.Unmarshal(misses, &before)
	counts = map[string]int{}
	for _, port := range prev {
		if found[port] {
			continue // seen again: its count starts over
		}
		key := fmt.Sprint(port)
		if n := before[key] + 1; n >= threshold {
			closed = append(closed, port)
		} else {
			counts[key] = n
			kept = append(kept, port)
		}
	}
	return closed, kept, counts
}

type openedPort struct {
	asset         db.Asset
	host          string
	port          int32
	before, after []int32
	source        map[string]any
}

// portOfURL returns the port a web address uses and whether it is HTTPS.
func portOfURL(raw string) (port int32, https, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return 0, false, false
	}
	https = u.Scheme == "https"
	if ps := u.Port(); ps != "" {
		n := 0
		if _, err := fmt.Sscanf(ps, "%d", &n); err != nil || n < 1 || n > 65535 {
			return 0, false, false
		}
		return int32(n), https, true
	}
	if https {
		return 443, true, true
	}
	return 80, false, true
}

// reportOpenedPorts writes the "port opened" events of this scan. It runs after the HTTP probe, so a
// port on which a web server answered is reported with what was actually found there (plain HTTP or
// HTTPS, status, title). For any other port the event names the service that usually uses the port
// number, which is a guess and is worded as one. httpDone says whether the HTTP probe completed.
func (x *run) reportOpenedPorts(ctx context.Context, httpDone bool) {
	ctx = context.WithoutCancel(ctx) // the ports were found; an interrupted scan must still report them
	for _, o := range x.portOpened {
		summary := fmt.Sprintf("Port %d is now open on %s%s", o.port, o.host, serviceHint(o.port))
		current := map[string]any{"ports": o.after}
		var seen *httpEndpoint
		if hp, err := x.Q.GetHostProfile(ctx, o.asset.ID); err == nil {
			var endpoints []httpEndpoint
			_ = json.Unmarshal(hp.HttpEndpoints, &endpoints)
			for i, e := range endpoints {
				if port, _, ok := portOfURL(e.URL); ok && port == o.port {
					seen = &endpoints[i]
					break
				}
			}
		}
		switch {
		case seen != nil:
			_, https, _ := portOfURL(seen.URL)
			proto := "plain HTTP"
			if https {
				proto = "HTTPS"
			}
			what := fmt.Sprintf("%d", seen.Status)
			if seen.Title != "" {
				what += ", “" + truncate(seen.Title, 80) + "”"
			}
			summary = fmt.Sprintf("Port %d is now open on %s — a web server answers there over %s (%s)", o.port, o.host, proto, what)
			current["service"] = map[string]any{"detected": true, "protocol": strings.ToLower(strings.ReplaceAll(proto, "plain ", "")), "url": seen.URL, "status": seen.Status, "title": seen.Title}
		case httpDone && !notHTTP[o.port]:
			hint := ""
			if s := tools.PortService[int(o.port)]; s != "" {
				hint = "; the port number is usually " + s
			}
			summary = fmt.Sprintf("Port %d is now open on %s (no web server answered there%s)", o.port, o.host, hint)
		}
		x.event(ctx, "PORT_OPENED", "medium", &o.asset, summary, map[string]any{"ports": o.before}, current, o.source, fmt.Sprintf("%d|%s", o.port, x.scan.ID))
	}
	x.portOpened = nil
}

// runServices examines the open ports on which no web server answered: what runs there, and whether
// it is misconfigured. It only looks at ports the port scan found open, on addresses that passed the
// probe rules (in scope, not behind a CDN, not internal unless allowed). What it identifies is stored
// with the host; a misconfiguration it shows becomes a finding like Nuclei's, under "nmap/<script>".
func (x *run) runServices(ctx context.Context, p *plan) {
	bg := context.WithoutCancel(ctx)
	rows, err := x.probeHosts(ctx)
	if err != nil {
		x.startExec(ctx, p)
		x.finish(ctx, p, "FAILED", tools.Result{ExitCode: -1, Err: err}, 0, 0, "")
		return
	}
	cfg := x.cfg["nmap"]
	type host struct {
		row   db.ListProbeHostsRow
		ports map[int32]bool // the ports of this host to examine
	}
	byIP := map[string][]*host{}
	var addrs []string
	union := map[int]bool{}
	for _, r := range rows {
		if r.CdnName != "" || len(r.Ports) == 0 {
			continue // behind a CDN the ports are the provider's
		}
		web := map[int32]bool{}
		var endpoints []httpEndpoint
		_ = json.Unmarshal(r.HttpEndpoints, &endpoints)
		for _, u := range append([]string{r.HttpUrl}, func() (out []string) {
			for _, e := range endpoints {
				out = append(out, e.URL)
			}
			return out
		}()...) {
			if port, _, ok := portOfURL(u); ok {
				web[port] = true
			}
		}
		h := &host{row: r, ports: map[int32]bool{}}
		for _, port := range r.Ports {
			if !web[port] {
				h.ports[port] = true
			}
		}
		if len(h.ports) == 0 {
			continue
		}
		for _, ip := range r.Ips {
			if a, err := netip.ParseAddr(ip); err != nil || !a.Is4() {
				continue
			}
			if len(byIP[ip]) == 0 {
				addrs = append(addrs, ip)
			}
			byIP[ip] = append(byIP[ip], h)
		}
	}
	left := 0
	if limit := max(1, cfg.Int("max_hosts")); len(addrs) > limit {
		left = len(addrs) - limit
		addrs = addrs[:limit]
	}
	for _, ip := range addrs {
		for _, h := range byIP[ip] {
			for port := range h.ports {
				union[int(port)] = true
			}
		}
	}
	if len(addrs) == 0 {
		x.startExec(ctx, p)
		x.finish(ctx, p, "COMPLETED", tools.Result{}, 0, 0, "Nothing to examine: no host has an open port other than its web servers.")
		return
	}
	ports := make([]int, 0, len(union))
	for port := range union {
		ports = append(ports, port)
	}
	var report bytes.Buffer
	var found []tools.NmapPort
	var done []string
	findings := 0
	p.counts = func() (int, int) { return findings, 0 }
	state, _ := x.runToolT(ctx, p, time.Duration(max(5, cfg.Int("max_minutes")))*time.Minute, func(dir string) (tools.Invocation, error) {
		return tools.NmapInvocation(x.Cfg.BinDir, dir, addrs, ports, cfg)
	}, func(line []byte) bool {
		report.Write(line)
		report.WriteByte('\n')
		return true
	}, func(state *string, res tools.Result) string {
		var perr error
		found, done, perr = tools.ParseNmapXML(report.Bytes())
		if perr != nil {
			if *state == "COMPLETED" {
				*state = "FAILED"
			}
			return "Nmap's report could not be read: " + truncate(perr.Error(), 200)
		}
		named := 0
		for _, f := range found {
			findings += len(tools.NmapFindings(f))
			if f.ServiceLabel() != "" {
				named++
			}
		}
		detail := fmt.Sprintf("%d of %d address(es) examined on %d port(s): %d open port(s) looked at, %d identified, %d finding(s)", len(done), len(addrs), len(ports), len(found), named, findings)
		if left > 0 {
			detail += fmt.Sprintf("; %d address(es) left for a later scan (limit per scan)", left)
		}
		if n := len(addrs) - len(done); n > 0 && *state == "COMPLETED" {
			detail += fmt.Sprintf("; %d not finished within the time per address", n)
		}
		return detail + "."
	})
	// Whatever Nmap reported is evidence, also from a run that was cut short.
	x.mu.Lock()
	defer x.mu.Unlock()
	byAddr := map[string][]tools.NmapPort{}
	for _, f := range found {
		byAddr[f.IP] = append(byAddr[f.IP], f)
	}
	checked := map[uuid.UUID]db.ListProbeHostsRow{}
	stored := map[uuid.UUID]bool{}
	for _, ip := range done {
		for _, h := range byIP[ip] {
			r := h.row
			checked[r.ID] = r
			var mine []tools.NmapPort
			for _, f := range byAddr[ip] {
				if h.ports[int32(f.Port)] {
					mine = append(mine, f)
				}
			}
			if !stored[r.ID] { // a host with several addresses keeps the first address's report
				stored[r.ID] = true
				sort.Slice(mine, func(i, j int) bool { return mine[i].Port < mine[j].Port })
				raw, _ := json.Marshal(append([]tools.NmapPort{}, mine...))
				names := map[string]bool{}
				for _, s := range r.Services {
					names[s] = true
				}
				for _, f := range mine {
					if f.Name != "" {
						names[f.Name] = true
					}
				}
				if err := x.Q.SetHostPortServices(bg, db.SetHostPortServicesParams{PortServices: raw, Services: keys(names), AssetID: r.ID}); err != nil {
					x.log.Error("could not store port services", "error", err.Error())
				}
				x.count("ports_identified", len(mine))
			}
			a := db.Asset{ID: r.ID, Generation: r.Generation, Type: r.Type, Value: r.Value}
			for _, f := range mine {
				at := fmt.Sprintf("tcp://%s:%d", r.Value, f.Port)
				for _, v := range tools.NmapFindings(f) {
					row, err := x.Q.UpsertVulnerability(bg, db.UpsertVulnerabilityParams{ID: uuid.Must(uuid.NewV7()), ProjectID: x.project.ID, AssetID: r.ID,
						TemplateID: "nmap/" + v.Script, Matcher: "", MatchedAt: at, Name: v.Name, Severity: v.Severity,
						Description: truncate(v.Description+" Service: "+f.ServiceLabel()+".", 2000), Tags: []string{"nmap", "misconfiguration"}, Refs: []string{},
						Extracted: []string{truncate(v.Evidence, 700)}, ScanID: &x.scan.ID, TemplatesVersion: "", EngineVersion: x.versions[p.tool], Endpoint: at})
					if err != nil {
						x.log.Error("could not store vulnerability", "error", err.Error())
						x.count("findings_not_stored", 1)
						continue
					}
					_ = x.Q.InsertVulnerabilitySighting(bg, db.InsertVulnerabilitySightingParams{VulnerabilityID: row.ID, ScanID: x.scan.ID, TemplatesVersion: ""})
					x.count("vulnerabilities_seen", 1)
					if row.Triage != "none" {
						continue // a person already decided about this finding
					}
					summary := fmt.Sprintf("%s: %s — %s", title(v.Severity), v.Name, at)
					if row.Generation > 1 {
						summary += " (back after being resolved)"
					}
					x.event(bg, "VULNERABILITY_FOUND", v.Severity, &a, summary, nil,
						map[string]any{"vulnerability_id": row.ID, "template_id": "nmap/" + v.Script, "name": v.Name, "severity": v.Severity, "matched_at": at},
						map[string]any{"module": p.module, "tool": p.tool}, fmt.Sprintf("%s|%d", row.ID, row.Generation))
				}
			}
		}
	}
	if state != "COMPLETED" || len(checked) == 0 {
		return // an incomplete look says nothing about what is gone
	}
	ids := make([]uuid.UUID, 0, len(checked))
	for id := range checked {
		ids = append(ids, id)
	}
	// A finding that was reported but could not be stored would look like one that was not reported.
	// Rather than count it as gone, nothing is counted as gone in this scan.
	if x.counters["findings_not_stored"] > 0 {
		x.warn("%d finding(s) were reported but could not be stored; no finding is counted as no longer reported in this scan", x.counters["findings_not_stored"])
		return
	}
	missed, err := x.Q.MissVulnerabilities(bg, db.MissVulnerabilitiesParams{ProjectID: x.project.ID, AssetIds: ids, ScanID: x.scan.ID, FromServiceScan: true})
	if err != nil {
		x.log.Error("could not update unreported vulnerabilities", "error", err.Error())
		return
	}
	for _, m := range missed {
		if m.Misses < x.threshold {
			continue
		}
		if err := x.Q.ResolveVulnerability(bg, m.ID); err != nil {
			continue
		}
		r := checked[m.AssetID]
		a := db.Asset{ID: r.ID, Generation: r.Generation, Type: r.Type, Value: r.Value}
		x.event(bg, "VULNERABILITY_RESOLVED", m.Severity, &a,
			fmt.Sprintf("No longer found: %s — %s (not reported in %d consecutive checks)", m.Name, truncate(m.MatchedAt, 200), m.Misses),
			map[string]any{"status": "open"}, map[string]any{"status": "resolved", "vulnerability_id": m.ID, "template_id": m.TemplateID},
			map[string]any{"module": p.module, "tool": p.tool}, fmt.Sprintf("%s|%d", m.ID, m.Generation))
		x.count("vulnerabilities_resolved", 1)
	}
}

func keysOf(m map[string]map[int32]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// addressHost makes an authorized IP address a host that the probing steps work on: an in-scope,
// verified asset whose profile says it points at itself. tool, when set, is recorded as the tool
// that found it; target marks an address that is itself a target of the project.
func (x *run) addressHost(ctx context.Context, ip, tool string, target bool) (db.Asset, error) {
	var attrs map[string]any
	if target {
		attrs = map[string]any{"target": true}
	}
	a, _, err := x.ensureAsset(ctx, "ip_address", ip, scope.InScope, attrs, false)
	if err != nil {
		return db.Asset{}, err
	}
	if err := x.Q.MarkAssetVerified(ctx, a.ID); err != nil {
		return db.Asset{}, err
	}
	if tool != "" {
		_ = x.Q.UpsertAssetSource(ctx, db.UpsertAssetSourceParams{AssetID: a.ID, ToolID: tool, Provider: ""})
	}
	cdn := tools.MatchCDN([]string{ip}, x.cfg["dnsx"].List("extra_cdn_ranges"))
	if err := x.Q.UpsertHostAddresses(ctx, db.UpsertHostAddressesParams{AssetID: a.ID, ProjectID: x.project.ID, Ips: []string{ip}, CdnChecked: true, CdnName: truncate(cdn, 60)}); err != nil {
		return db.Asset{}, err
	}
	return a, nil
}

// runPTR asks DNS which hostname each address host claims to be. It applies to address targets only:
// for a hostname the forward lookup already says where it points. A name found this way is recorded
// and related to its address; whether it may be scanned is decided by the project's scope like for
// any other name, so in a project of addresses alone it is listed as out of scope.
func (x *run) runPTR(ctx context.Context, p *plan) {
	rows, err := x.probeHosts(ctx)
	if err != nil {
		x.finish(ctx, p, "FAILED", tools.Result{ExitCode: -1, Err: err}, 0, 0, "")
		return
	}
	byIP := map[string]db.ListProbeHostsRow{}
	var addrs []string
	for _, r := range rows {
		if r.Type == "ip_address" {
			byIP[r.Value] = r
			addrs = append(addrs, r.Value)
		}
	}
	if len(addrs) == 0 {
		x.finish(ctx, p, "COMPLETED", tools.Result{}, 0, 0, "No address to look up: none of the address targets is a host yet (nothing answered the port scan).")
		return
	}
	names := map[string][]string{}
	x.runToolT(ctx, p, x.Cfg.ToolTimeout, func(dir string) (tools.Invocation, error) {
		return tools.DnsxPTRInvocation(x.Cfg.BinDir, dir, addrs, x.cfg["dnsx-ptr"])
	}, func(line []byte) bool {
		f, ok := tools.ParseDnsxLine(line)
		if !ok {
			return false
		}
		if _, asked := byIP[f.Host]; !asked {
			return false
		}
		var found []string
		for _, raw := range f.Records["PTR"] {
			if h, err := scope.CanonicalHost(raw); err == nil {
				found = append(found, h)
			}
		}
		if len(found) == 0 {
			return false
		}
		sort.Strings(found)
		x.mu.Lock()
		names[f.Host] = found
		x.mu.Unlock()
		return true
	}, func(state *string, res tools.Result) string {
		n := 0
		for _, l := range names {
			n += len(l)
		}
		return fmt.Sprintf("%d address(es) asked; %d of them have a name (%d name(s) in all).", len(addrs), len(names), n)
	})
	// A name that was returned is evidence whether or not the run ended cleanly.
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, ip := range addrs {
		list := names[ip]
		if len(list) == 0 {
			continue
		}
		row := byIP[ip]
		addr, err := x.Q.GetAssetByKey(ctx, db.GetAssetByKeyParams{ProjectID: x.project.ID, Type: "ip_address", Value: ip})
		if err != nil {
			continue
		}
		x.mergeAttributes(ctx, addr, map[string]any{"ptr": list})
		x.observe(ctx, p, addr, map[string]any{"ptr": list})
		for _, name := range list {
			sc := x.scope.ClassifyHost(name)
			a, isNew, err := x.ensureAsset(ctx, typeOf(name), name, sc, nil, false)
			if err != nil {
				x.log.Error("could not store asset", "error", err.Error())
				continue
			}
			_ = x.Q.UpsertAssetSource(ctx, db.UpsertAssetSourceParams{AssetID: a.ID, ToolID: p.tool, Provider: "ptr"})
			_ = x.Q.UpsertRelationship(ctx, db.UpsertRelationshipParams{FromAssetID: row.ID, ToAssetID: a.ID, Type: "ptr_to"})
			x.count("ptr_names", 1)
			if !isNew || sc == scope.Excluded {
				continue
			}
			sev := "low" // a name outside the scope is worth knowing, not worth an alarm
			if sc == scope.InScope {
				sev = "medium"
			}
			x.event(ctx, "ASSET_DISCOVERED", sev, &a, fmt.Sprintf("New hostname %s — reverse DNS (PTR) of %s", name, ip), nil,
				map[string]any{"type": a.Type, "value": name, "scope_status": sc, "address": ip}, map[string]any{"module": p.module, "tool": p.tool}, "")
		}
	}
}

func serviceHint(port int32) string {
	if s := tools.PortService[int(port)]; s != "" {
		return " (usually " + s + ")"
	}
	return ""
}

// Ports where an HTTP request is pointless or impolite; the HTTP probe leaves them alone.
var notHTTP = map[int32]bool{21: true, 22: true, 23: true, 25: true, 53: true, 110: true, 143: true, 445: true, 465: true, 587: true, 993: true,
	995: true, 1433: true, 1521: true, 3306: true, 3389: true, 5432: true, 5672: true, 5900: true, 6379: true, 9092: true, 11211: true, 27017: true}

type httpEndpoint struct {
	URL string `json:"url"`
	// FinalURL is where redirects from URL ended; Status, Title and Server are that page's.
	FinalURL string   `json:"final_url,omitempty"`
	Status   int      `json:"status"`
	Title  string   `json:"title"`
	Server string   `json:"server"`
	Tech   []string `json:"tech"`
}

// runHTTP requests the web pages of the probe hosts: status, title, server, technologies, CDN.
func (x *run) runHTTP(ctx context.Context, p *plan) {
	rows, err := x.probeHosts(ctx)
	if err != nil {
		x.finish(ctx, p, "FAILED", tools.Result{ExitCode: -1, Err: err}, 0, 0, "")
		return
	}
	if len(rows) == 0 {
		x.finish(ctx, p, "COMPLETED", tools.Result{}, 0, 0, "No verified host to probe.")
		return
	}
	cfg := x.cfg["httpx"]
	byHost := map[string]db.ListProbeHostsRow{}
	var targets []string
	wasUp := false
	for _, r := range rows {
		byHost[r.Value] = r
		wasUp = wasUp || (r.HttpUp != nil && *r.HttpUp)
		targets = append(targets, r.Value)
		seen := map[string]bool{"80": true, "443": true}
		n := 0
		for _, port := range r.Ports {
			// A web server can speak plain HTTP on 443. The probe only tries HTTPS there on its own,
			// so when the port is known to be open it is also asked for plain HTTP.
			if port == 443 {
				targets = append(targets, tools.PlainHTTPTarget(r.Value, 443))
			}
			ps := fmt.Sprint(port)
			if !seen[ps] && !notHTTP[port] && n < 10 {
				seen[ps] = true
				targets = append(targets, r.Value+":"+ps)
				n++
			}
		}
		for _, ps := range cfg.List("extra_ports") {
			if !seen[ps] && !strings.Contains(ps, "-") {
				seen[ps] = true
				targets = append(targets, r.Value+":"+ps)
			}
		}
	}
	results := map[string][]tools.Finding{}
	state, _ := x.runTool(ctx, p, func(dir string) (tools.Invocation, error) {
		return tools.HttpxInvocation(x.Cfg.BinDir, dir, targets, cfg, x.cfg["dnsx"].List("resolvers"), x.Cfg.AllowInternalProbe, x.scope.ExcludedNetworks())
	}, func(line []byte) bool {
		f, ok := tools.ParseHttpxLine(line)
		if !ok {
			return false
		}
		h := strings.TrimSuffix(strings.ToLower(f.Host), ".")
		if _, known := byHost[h]; !known {
			return false
		}
		x.mu.Lock()
		results[h] = append(results[h], f)
		x.mu.Unlock()
		return !f.Failed
	})
	if state != "COMPLETED" {
		return
	}
	anyUp := false
	for _, fs := range results {
		for _, f := range fs {
			anyUp = anyUp || !f.Failed
		}
	}
	if !anyUp && wasUp {
		x.warn("no host answered HTTP although some did before; treated as a probe failure, nothing was changed")
		x.httpBlackout = true
		return
	}
	for _, r := range rows {
		var ok []tools.Finding
		cdn := ""
		for _, f := range results[r.Value] {
			if f.CDNName != "" {
				cdn = f.CDNName
			}
			if !f.Failed {
				ok = append(ok, f)
			}
		}
		// Plain HTTP on 443 is only a finding of its own when HTTPS did not answer there: a normal
		// HTTPS server answers such a request with an error page ("plain HTTP sent to HTTPS port").
		httpsOn443 := false
		for _, f := range ok {
			httpsOn443 = httpsOn443 || f.URL == "https://"+r.Value || f.URL == "https://"+r.Value+":443"
		}
		if httpsOn443 {
			kept := ok[:0]
			for _, f := range ok {
				if f.URL != tools.PlainHTTPTarget(r.Value, 443) {
					kept = append(kept, f)
				}
			}
			ok = kept
		}
		sort.Slice(ok, func(i, j int) bool {
			si, sj := strings.HasPrefix(ok[i].URL, "https://"), strings.HasPrefix(ok[j].URL, "https://")
			if si != sj {
				return si
			}
			return len(ok[i].URL) < len(ok[j].URL) || (len(ok[i].URL) == len(ok[j].URL) && ok[i].URL < ok[j].URL)
		})
		up := len(ok) > 0
		var status *int32
		var primary tools.Finding
		techSet := map[string]bool{}
		endpoints := []httpEndpoint{}
		if up {
			primary = ok[0]
			for _, f := range ok {
				if f.StatusCode < 400 {
					primary = f
					break
				}
			}
			st := int32(primary.StatusCode)
			status = &st
			for _, f := range ok {
				for _, t := range f.Tech {
					techSet[truncate(t, 80)] = true
				}
				if len(endpoints) < 12 {
					endpoints = append(endpoints, httpEndpoint{URL: truncate(f.URL, 300), FinalURL: truncate(f.FinalURL, 300), Status: f.StatusCode, Title: truncate(f.Title, 200),
						Server: truncate(f.Server, 100), Tech: f.Tech})
				}
			}
		}
		tech := keys(techSet)
		for i, t := range tech {
			tech[i] = strings.Replace(t, ":", " ", 1) // "Nginx:1.30.6" reads better as "Nginx 1.30.6"
		}
		if r.HttpCheckedAt != nil { // not the first look: report changes
			a := db.Asset{ID: r.ID, Generation: r.Generation, Type: r.Type, Value: r.Value}
			prevUp := r.HttpUp != nil && *r.HttpUp
			prevStatus := int32(0)
			if r.HttpStatus != nil {
				prevStatus = *r.HttpStatus
			}
			src := map[string]any{"module": p.module, "tool": p.tool}
			switch {
			case prevUp && !up:
				// No answer in one scan may only mean that the host was unreachable for a moment. What
				// is stored about its last answer stays until enough scans in a row got none; then it
				// is reported, once.
				if int(r.HttpMisses)+1 < int(x.threshold) {
					if err := x.Q.MissHostHTTP(ctx, r.ID); err != nil {
						x.log.Error("could not count a missing HTTP answer", "error", err.Error())
					}
					x.count("http_missed_unconfirmed", 1)
					x.count("hosts_http_up", 1) // still counted as answering until confirmed otherwise
					continue
				}
				summary := fmt.Sprintf("%s stopped answering HTTP (was %d)", r.Value, prevStatus)
				if x.threshold > 1 {
					summary = fmt.Sprintf("%s stopped answering HTTP (was %d; no answer in %d scans in a row)", r.Value, prevStatus, x.threshold)
				}
				x.event(ctx, "HTTP_STATUS_CHANGED", "medium", &a, summary,
					map[string]any{"up": true, "status": prevStatus}, map[string]any{"up": false}, src, "down|"+x.scan.ID.String())
			case !prevUp && up:
				x.event(ctx, "HTTP_STATUS_CHANGED", "medium", &a, fmt.Sprintf("%s now answers HTTP (%d)", r.Value, *status),
					map[string]any{"up": false}, map[string]any{"up": true, "status": *status}, src, "up|"+x.scan.ID.String())
			case up && prevStatus >= 300 && prevStatus < 400 && primary.FinalURL != "":
				// The stored status was a redirect and this probe followed it: the number differs
				// because the probe now looks at where the redirect leads, not because the host changed.
			case up && prevStatus != *status:
				x.event(ctx, "HTTP_STATUS_CHANGED", "low", &a, fmt.Sprintf("%s now returns HTTP %d (was %d)", r.Value, *status, prevStatus),
					map[string]any{"status": prevStatus}, map[string]any{"status": *status}, src, fmt.Sprintf("%d|%s", *status, x.scan.ID))
			}
		}
		raw, _ := json.Marshal(endpoints)
		tech2 := make([]string, 0, len(tech))
		for t := range techSet {
			tech2 = append(tech2, t)
		}
		if err := x.Q.SetHostHTTP(ctx, db.SetHostHTTPParams{HttpUp: &up, HttpStatus: status, HttpUrl: truncate(primary.URL, 300),
			HttpTitle: truncate(primary.Title, 200), HttpServer: truncate(primary.Server, 100), HttpEndpoints: raw, Tech: tech,
			Services: tools.Services(tech2, primary.Server, r.Ports), CdnSeen: len(results[r.Value]) > 0, CdnName: truncate(cdn, 60), AssetID: r.ID}); err != nil {
			x.log.Error("could not store HTTP probe result", "error", err.Error())
		}
		if up {
			x.count("hosts_http_up", 1)
		}
	}
	x.count("hosts_http_probed", len(rows))
}

// ---------- vulnerability assessment (intrusiveness level 3) ----------

// nucleiMu serialises template updates and checks within one worker: both use the same directory.
var nucleiMu sync.Mutex

func (r *Runner) nucleiHome() string {
	if r.Cfg.ToolDataDir == "" {
		return ""
	}
	return r.Cfg.ToolDataDir + "/nuclei"
}

// recordTemplateState stores what this worker knows about the Nuclei installation and re-indexes
// the template catalogue when the installed version is not the indexed one. It returns the
// installed template version ("" = none).
func (r *Runner) recordTemplateState(ctx context.Context, started time.Time, ok bool, errText string) string {
	home := r.nucleiHome()
	ver := tools.NucleiTemplatesVersion(home)
	if ver == "unknown" {
		ver = "" // an incomplete installation is not a version
	}
	if err := r.Q.SetNucleiState(ctx, db.SetNucleiStateParams{EngineVersion: r.Installed()["nuclei"].Version, LastError: truncate(errText, 300),
		Ok: ok, TemplatesVersion: ver, WorkerID: r.WorkerID, StartedAt: started}); err != nil {
		r.Log.Error("could not record the Nuclei state", "error", err.Error())
		return ver
	}
	if !tools.NucleiTemplatesUsable(home) {
		return ver
	}
	if st, err := r.Q.GetNucleiState(ctx); err == nil && (st.IndexedVersion != ver || st.TemplatesTotal == 0) {
		r.indexTemplates(ctx, home, ver)
	}
	return ver
}

func (r *Runner) indexTemplates(ctx context.Context, home, ver string) {
	started := time.Now()
	list, err := tools.ScanTemplates(tools.NucleiTemplatesDir(home))
	if err != nil || len(list) == 0 {
		r.Log.Warn("template catalogue not indexed", "templates", len(list), "error", fmt.Sprint(err))
		return
	}
	rows := make([]db.InsertNucleiTemplatesParams, 0, len(list))
	for _, t := range list {
		rows = append(rows, db.InsertNucleiTemplatesParams{Path: t.Path, TemplateID: t.ID, Name: t.Name, Severity: t.Severity, Protocol: t.Protocol,
			Category: t.Category, Tags: nonNil(t.Tags), Authors: nonNil(t.Authors), Description: t.Description, Refs: nonNil(t.References), Verified: t.Verified})
	}
	tx, err := r.Pool.Begin(ctx)
	if err != nil {
		return
	}
	defer tx.Rollback(ctx)
	q := r.Q.WithTx(tx)
	if err := q.DeleteNucleiTemplates(ctx); err != nil {
		r.Log.Error("template catalogue not indexed", "error", err.Error())
		return
	}
	if _, err := q.InsertNucleiTemplates(ctx, rows); err != nil {
		r.Log.Error("template catalogue not indexed", "error", err.Error())
		return
	}
	if err := q.SetNucleiIndexed(ctx, db.SetNucleiIndexedParams{IndexedVersion: ver, TemplatesTotal: int32(len(rows))}); err != nil {
		return
	}
	if err := tx.Commit(ctx); err == nil {
		r.Log.Info("template catalogue indexed", "templates", len(rows), "version", ver, "duration_ms", time.Since(started).Milliseconds())
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// UpdateTemplates updates the Nuclei templates outside a scan (the manual "update now" and the
// automatic background update) and refreshes the catalogue.
func (r *Runner) UpdateTemplates(ctx context.Context) error {
	home := r.nucleiHome()
	if home == "" {
		return errors.New("no persistent tool data directory is configured")
	}
	if !r.Installed()["nuclei"].Installed {
		return errors.New("nuclei is not installed on this worker")
	}
	nucleiMu.Lock()
	defer nucleiMu.Unlock()
	started := time.Now()
	_ = r.Q.SetNucleiUpdating(ctx, r.WorkerID)
	dir, err := os.MkdirTemp("", "wt-ut-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	errText := ""
	// On a fresh installation Nuclei's first run has been seen to leave the template directory
	// without its version record (lab, v3.11.1); a second run completes it. Try twice.
	for attempt := 1; attempt <= 2; attempt++ {
		errText = ""
		inv, err := tools.NucleiUpdateInvocation(r.Cfg.BinDir, dir, home)
		if err != nil {
			errText = err.Error()
			break
		}
		res := tools.Run(ctx, inv, 15*time.Minute, nil, nil)
		switch {
		case res.Err != nil:
			errText = "the update did not complete: " + res.Err.Error()
		case !tools.NucleiTemplatesUsable(home):
			errText = "the templates were not installed completely (does this worker reach github.com?)"
		}
		r.Log.Info("template update run", "attempt", attempt, "exit_code", res.ExitCode, "error", errText, "stderr_tail", truncate(res.Stderr, 600))
		if errText == "" || ctx.Err() != nil {
			break
		}
	}
	ver := r.recordTemplateState(context.WithoutCancel(ctx), started, errText == "", errText)
	r.Log.Info("template update finished", "templates_version", ver, "error", errText, "duration_ms", time.Since(started).Milliseconds())
	if errText != "" {
		return errors.New(errText)
	}
	return nil
}

// runNucleiUpdate brings the Nuclei templates up to date as a step of a scan. It returns whether
// templates are installed afterwards: a failed update with templates already present is a warning,
// not a stop.
func (x *run) runNucleiUpdate(ctx context.Context, p *plan) bool {
	home := x.nucleiHome()
	nucleiMu.Lock()
	defer nucleiMu.Unlock()
	before := tools.NucleiTemplatesVersion(home)
	if before == "unknown" {
		before = "" // an incomplete installation: treat as not installed
	}
	if !x.cfg["nuclei"].Bool("update_before_scan") && before != "" {
		_ = x.Q.StartToolExecution(ctx, db.StartToolExecutionParams{ToolVersion: x.versions[p.tool], ID: p.id})
		x.finish(ctx, p, "COMPLETED", tools.Result{}, 0, 0, "Not updated: updating before every check is switched off in the Nuclei settings. Installed templates: "+before+".")
		return ctx.Err() == nil
	}
	ready := false
	started := time.Now()
	state, res := x.runToolT(ctx, p, 15*time.Minute, func(dir string) (tools.Invocation, error) {
		return tools.NucleiUpdateInvocation(x.Cfg.BinDir, dir, home)
	}, nil, func(state *string, res tools.Result) string {
		now := tools.NucleiTemplatesVersion(home)
		if now == "unknown" {
			now = ""
		}
		ready = now != ""
		switch {
		case *state == "COMPLETED" && now == "":
			*state = "FAILED"
			return "The templates could not be installed. Does this worker reach github.com?"
		case *state == "COMPLETED" && before == "":
			return "Templates installed (" + now + ")."
		case *state == "COMPLETED" && before != now:
			return "Templates updated from " + before + " to " + now + "."
		case *state == "COMPLETED":
			return "Templates are up to date (" + now + ")."
		case ready && *state != "CANCELLED":
			x.warn("the Nuclei templates could not be updated; the check used the templates already installed (%s)", now)
			return "Update failed; continuing with the installed templates (" + now + ")."
		}
		return ""
	})
	errText := ""
	if state != "COMPLETED" {
		errText = "the update did not complete (" + strings.ToLower(state) + ")"
		if res.Err != nil {
			errText += ": " + x.redact(res.Err.Error())
		}
	}
	if state != "CANCELLED" {
		x.recordTemplateState(context.WithoutCancel(ctx), started, state == "COMPLETED", errText)
	}
	return ready && ctx.Err() == nil
}

// findingEndpoint is the part of a match location that identifies a finding: scheme://host[:port].
// The path is evidence, not identity (a template may match through a different path next time).
func findingEndpoint(matchedAt, host string) string {
	if t, h, ok := tools.NucleiTarget(matchedAt); ok && h == host {
		return t
	}
	return host
}

func title(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// runNuclei is the vulnerability assessment of a scan. It works from what the earlier steps
// established — verified, in-scope hostnames and the web addresses the HTTP probe found on them —
// and records for every host whether it was checked and, if not, why. Findings are stored as they
// arrive, so an interrupted check keeps them; only a completed check can count towards resolving a
// finding that is no longer reported.
func (x *run) runNuclei(ctx context.Context, p *plan, httpState string) {
	bg := context.WithoutCancel(ctx)
	rows, err := x.probeHosts(ctx)
	if err != nil {
		x.finish(ctx, p, "FAILED", tools.Result{ExitCode: -1, Err: err}, 0, 0, "")
		return
	}
	cfg := x.cfg["nuclei"]
	home := x.nucleiHome()
	tplVersion := tools.NucleiTemplatesVersion(home)
	var projectPolicy map[string]any
	if len(x.project.VulnPolicy) > 0 {
		_ = json.Unmarshal(x.project.VulnPolicy, &projectPolicy)
	}
	policy := tools.ResolveNucleiPolicy(cfg, projectPolicy)

	aliasOf := map[uuid.UUID]string{}
	if !cfg.Bool("check_third_party_hosted") {
		if al, err := x.Q.ListThirdPartyAliases(ctx, x.project.ID); err == nil {
			for _, a := range al {
				aliasOf[a.AssetID] = a.Target
			}
		}
	}
	byHost := map[string]db.ListProbeHostsRow{}
	skipped := map[string][]uuid.UUID{} // reason -> hosts
	var targets []string
	var ids []uuid.UUID
	for _, r := range rows {
		switch target, isAlias := aliasOf[r.ID]; {
		case x.httpBlackout:
			skipped["no host answered the HTTP probe in this scan"] = append(skipped["no host answered the HTTP probe in this scan"], r.ID)
			continue
		case r.HttpCheckedAt == nil:
			skipped["not probed for HTTP yet"] = append(skipped["not probed for HTTP yet"], r.ID)
			continue
		case r.HttpUp == nil || !*r.HttpUp:
			skipped["does not answer HTTP"] = append(skipped["does not answer HTTP"], r.ID)
			continue
		case r.HttpMisses > 0:
			// It did not answer in the latest probe, and is not yet counted as down (repeated-miss
			// rule). Checking it would find nothing and count its findings as no longer there.
			skipped["did not answer HTTP in the latest probe"] = append(skipped["did not answer HTTP in the latest probe"], r.ID)
			continue
		case isAlias && r.CdnName == "":
			reason := "alias of " + truncate(target, 120) + ", which is outside the project's scope (third-party hosting)"
			skipped[reason] = append(skipped[reason], r.ID)
			continue
		}
		var endpoints []httpEndpoint
		_ = json.Unmarshal(r.HttpEndpoints, &endpoints)
		urls := []string{r.HttpUrl}
		for _, e := range endpoints {
			urls = append(urls, e.URL)
		}
		seen := map[string]bool{}
		for _, u := range urls {
			t, host, ok := tools.NucleiTarget(u)
			if !ok || host != r.Value || seen[t] || len(seen) >= 6 {
				continue
			}
			seen[t] = true
			targets = append(targets, t)
		}
		if len(seen) > 0 {
			byHost[r.Value] = r
			ids = append(ids, r.ID)
		} else {
			skipped["no usable web address"] = append(skipped["no usable web address"], r.ID)
		}
	}
	nSkipped := 0
	var reasons []string
	for reason, list := range skipped {
		nSkipped += len(list)
		reasons = append(reasons, fmt.Sprintf("%d %s", len(list), reason))
		if err := x.Q.SetHostsVulnStatus(bg, db.SetHostsVulnStatusParams{Status: "skipped", Detail: truncate(reason, 300), ScanID: x.scan.ID,
			TemplatesVersion: tplVersion, AssetIds: list}); err != nil {
			x.log.Error("could not record assessment coverage", "error", err.Error())
		}
	}
	sort.Strings(reasons)
	x.count("hosts_vuln_skipped", nSkipped)
	// Coverage depends on the HTTP probe: say so when it did not do its part in this scan.
	prereq := ""
	switch httpState {
	case "COMPLETED":
	case "":
		prereq = "The HTTP probe (httpx) did not run in this scan, so only web servers known from earlier scans were checked."
	default:
		prereq = "The HTTP probe did not complete in this scan (" + strings.ToLower(strings.ReplaceAll(httpState, "_", " ")) + "), so only web servers known from earlier scans were checked; new hosts may be missing."
	}
	if prereq != "" {
		x.warn("vulnerability assessment coverage is reduced: %s", prereq)
	}
	coverage := func(checked string) string {
		d := checked
		if nSkipped > 0 {
			d += fmt.Sprintf(" Not checked: %s.", strings.Join(reasons, "; "))
		}
		if prereq != "" {
			d += " " + prereq
		}
		return strings.TrimSpace(d)
	}
	if len(targets) == 0 {
		_ = x.Q.StartToolExecution(ctx, db.StartToolExecutionParams{ToolVersion: x.versions[p.tool], ID: p.id})
		x.finish(ctx, p, "COMPLETED", tools.Result{}, 0, 0, coverage("No in-scope host with a web server to check."))
		return
	}
	nucleiMu.Lock()
	defer nucleiMu.Unlock()
	var last tools.NucleiStats
	state, _ := x.runToolT(ctx, p, time.Duration(cfg.Int("max_minutes"))*time.Minute, func(dir string) (tools.Invocation, error) {
		inv, err := tools.NucleiInvocation(x.Cfg.BinDir, dir, home, targets, cfg, policy, x.cfg["dnsx"].List("resolvers"), x.Cfg.AllowInternalProbe, x.scope.ExcludedNetworks())
		inv.OnStderr = func(line []byte) {
			if st, ok := tools.ParseNucleiStats(line); ok {
				last = st
				x.step(ctx, fmt.Sprintf("Checking for vulnerabilities — %d%% (%d of %d requests, %d findings so far)", st.Percent, st.Requests, st.Total, st.Matched))
			}
		}
		return inv, err
	}, func(line []byte) bool {
		f, ok := tools.ParseNucleiLine(line)
		if !ok || f.Vuln == nil {
			return false
		}
		r, known := byHost[f.Host]
		if !known {
			return false // not a host this check was asked about
		}
		v := f.Vuln
		x.mu.Lock()
		defer x.mu.Unlock()
		row, err := x.Q.UpsertVulnerability(ctx, db.UpsertVulnerabilityParams{ID: uuid.Must(uuid.NewV7()), ProjectID: x.project.ID, AssetID: r.ID,
			TemplateID: v.TemplateID, Matcher: truncate(v.Matcher, 200), MatchedAt: truncate(v.MatchedAt, 500), Name: truncate(v.Name, 300),
			Severity: v.Severity, Description: truncate(v.Description, 2000), Tags: nonNil(v.Tags), Refs: nonNil(v.References), Extracted: nonNil(v.Extracted),
			ScanID: &x.scan.ID, TemplatesVersion: tplVersion, EngineVersion: x.versions[p.tool], Endpoint: findingEndpoint(v.MatchedAt, f.Host)})
		if err != nil {
			x.log.Error("could not store vulnerability", "error", err.Error())
			x.count("findings_not_stored", 1)
			return false
		}
		_ = x.Q.InsertVulnerabilitySighting(ctx, db.InsertVulnerabilitySightingParams{VulnerabilityID: row.ID, ScanID: x.scan.ID, TemplatesVersion: tplVersion})
		x.count("vulnerabilities_seen", 1)
		if row.Triage != "none" {
			return true // a person already decided about this finding: recorded, not announced again
		}
		a := db.Asset{ID: r.ID, Generation: r.Generation, Type: r.Type, Value: r.Value}
		summary := fmt.Sprintf("%s: %s — %s", title(v.Severity), v.Name, truncate(v.MatchedAt, 200))
		if row.Generation > 1 {
			summary += " (back after being resolved)"
		}
		x.event(ctx, "VULNERABILITY_FOUND", v.Severity, &a, summary, nil,
			map[string]any{"vulnerability_id": row.ID, "template_id": v.TemplateID, "name": v.Name, "severity": v.Severity, "matched_at": v.MatchedAt,
				"templates_version": tplVersion},
			map[string]any{"module": p.module, "tool": p.tool}, fmt.Sprintf("%s|%d", row.ID, row.Generation))
		return true
	}, func(state *string, _ tools.Result) string {
		checked := fmt.Sprintf("%d host(s), %d web address(es) checked with templates %s", len(ids), len(targets), tplVersion)
		if last.Total > 0 {
			checked += fmt.Sprintf(" (%d requests)", last.Requests)
		}
		if *state != "COMPLETED" {
			checked = "Interrupted: " + checked + "; findings so far were kept"
		}
		return coverage(checked + ".")
	})
	if state != "COMPLETED" {
		_ = x.Q.SetHostsVulnStatus(bg, db.SetHostsVulnStatusParams{Status: "incomplete", Detail: "the check was interrupted (" + strings.ToLower(strings.ReplaceAll(state, "_", " ")) + ")",
			ScanID: x.scan.ID, TemplatesVersion: tplVersion, AssetIds: ids})
		x.warn("the vulnerability check did not complete (%s); findings made so far were kept and nothing was marked resolved", strings.ToLower(strings.ReplaceAll(state, "_", " ")))
		return
	}
	if err := x.Q.SetHostsVulnStatus(bg, db.SetHostsVulnStatusParams{Status: "checked", Detail: "", ScanID: x.scan.ID, TemplatesVersion: tplVersion, AssetIds: ids}); err != nil {
		x.log.Error("could not record checked hosts", "error", err.Error())
	}
	x.count("hosts_vuln_checked", len(ids))
	if x.counters["findings_not_stored"] > 0 {
		x.warn("%d finding(s) were reported but could not be stored; no finding is counted as no longer reported in this scan", x.counters["findings_not_stored"])
		return
	}
	// The findings this check could have reported: at the addresses it was given (or recorded per
	// host), of the severities and from the templates the policy selected.
	endpoints := append([]string{}, targets...)
	for _, r := range byHost {
		endpoints = append(endpoints, r.Value)
	}
	missed, err := x.Q.MissVulnerabilities(bg, db.MissVulnerabilitiesParams{ProjectID: x.project.ID, AssetIds: ids, ScanID: x.scan.ID, FromServiceScan: false,
		Endpoints: endpoints, Severities: policy.Severities, ExcludedIds: policy.ExcludeIDs})
	if err != nil {
		x.log.Error("could not update unreported vulnerabilities", "error", err.Error())
		return
	}
	hostOf := map[uuid.UUID]db.ListProbeHostsRow{}
	for _, r := range byHost {
		hostOf[r.ID] = r
	}
	for _, m := range missed {
		if m.Misses < x.threshold {
			continue
		}
		if err := x.Q.ResolveVulnerability(bg, m.ID); err != nil {
			continue
		}
		r := hostOf[m.AssetID]
		a := db.Asset{ID: r.ID, Generation: r.Generation, Type: r.Type, Value: r.Value}
		x.event(bg, "VULNERABILITY_RESOLVED", m.Severity, &a,
			fmt.Sprintf("No longer found: %s — %s (not reported in %d consecutive checks)", m.Name, truncate(m.MatchedAt, 200), m.Misses),
			map[string]any{"status": "open"}, map[string]any{"status": "resolved", "vulnerability_id": m.ID, "template_id": m.TemplateID},
			map[string]any{"module": p.module, "tool": p.tool}, fmt.Sprintf("%s|%d", m.ID, m.Generation))
		x.count("vulnerabilities_resolved", 1)
	}
}
