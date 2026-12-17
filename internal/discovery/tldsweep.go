package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/publicsuffix"

	"github.com/watchtower-easm/watchtower/internal/scansnap"
	"github.com/watchtower-easm/watchtower/internal/scope"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/tools"
)

// TLD brute force: the project's root domains are looked for under other endings (example.com ->
// example.net, example.co.uk, ...). It is the one step that changes what a project is authorized to
// scan: a domain it finds is added to the project as a root domain target. That is the owner's
// decision (2026-12-16) and the reason the tool is off unless a project ticks it.
//
// It runs while the scan is being prepared, before anything is planned, so that the rest of the
// scan is planned for the domains it added exactly as for the domains a person entered. Its tool
// execution row does not exist yet at that point: the outcome is kept and recorded when the scan
// starts executing (recordTLD).
//
// What counts as found: the candidate has NS records (a registered domain is a delegated one),
// while a made-up name under the same ending has none. Names in the project's exclusions are never
// asked about, which is how a person keeps a domain that is not theirs out for good.
//
// "Registered" says nothing about the owner. A real run on 2026-12-16 found 20 other domains for
// one name, of which 2 used the name servers of the project's own domain; the rest were parked or
// hosted by unrelated companies. So, unless the setting is switched off, a found domain is added
// only when it shares a name server with a root domain the project already has.

const (
	tldToolID = "tld-bruteforce"
	tldInput  = "look for the domains under other endings"
	// tldMaxNames bounds one sweep (candidates and control names together).
	tldMaxNames = 60000
	// tldMaxTargets is the API's limit of targets per project.
	tldMaxTargets = 500
)

type tldOutcome struct {
	state    string
	res      tools.Result
	found    int
	rejected int
	detail   string
	took     time.Duration
}

func nameList(names []string) string {
	const show = 20
	if len(names) <= show {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:show], ", "), len(names)-show)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// sweepTLDs runs the TLD brute force when the project ticked it. Domains it finds become targets
// and x.scope is rebuilt to hold them. It returns the step's plan, or nil when the tool is not part
// of this scan.
func (x *run) sweepTLDs(ctx context.Context, st []scope.Target, se []scope.Exclusion, global map[string]db.Tool,
	projectTools map[string]bool, installed map[string]tools.Installation) *plan {
	d, ok := tools.Lookup(tldToolID)
	if !ok {
		return nil
	}
	if on, _ := x.usable(d, global, projectTools); !on {
		return nil
	}
	p := &plan{id: uuid.Must(uuid.NewV7()), kind: "tld", module: d.Module, tool: d.ID, input: tldInput, state: "PENDING"}
	if !installed[d.ID].Installed {
		p.skip = "The tool is not installed on this worker."
		if e := installed[d.ID].Error; e != "" {
			p.skip += " (" + e + ")"
		}
		return p
	}
	// The names to look for: what stands in front of the public suffix of each root domain target.
	seen := map[string]bool{}
	var labels, ownRoots []string
	for _, t := range st {
		if t.Type != scope.TypeRootDomain || x.scope.ClassifyHost(t.Value) != scope.InScope {
			continue
		}
		if tools.IsSafeHost(t.Value) {
			ownRoots = append(ownRoots, t.Value)
		}
		suffix, _ := publicsuffix.PublicSuffix(t.Value)
		label := strings.TrimSuffix(t.Value, "."+suffix)
		if label == "" || label == t.Value || strings.Contains(label, ".") || seen[label] {
			continue
		}
		seen[label] = true
		labels = append(labels, label)
	}
	sort.Strings(labels)
	if len(labels) == 0 {
		p.skip = "The project has no root domain among its targets, so there is no name to look for under other endings."
		return p
	}
	own := tools.ParseStored(d, global[d.ID].Config)
	type cand struct{ host, ending string }
	var cands []cand
	control := map[string]string{} // ending -> a made-up name under it
	// The project's own root domains are asked about too: their name servers are what a found
	// domain is compared with.
	hosts := append([]string{}, ownRoots...)
	excluded, cut := 0, false
sweep:
	for _, label := range labels {
		for _, e := range tools.TLDEndings(own) {
			h := label + "." + e
			// Only a name a person could have entered as a root domain: not a public suffix, not a
			// name below a registrable one.
			if t, err := scope.ParseTarget(h); err != nil || t.Type != scope.TypeRootDomain || t.Value != h || !tools.IsSafeHost(h) {
				continue
			}
			switch x.scope.ClassifyHost(h) {
			case scope.InScope:
				continue // a target already
			case scope.Excluded:
				excluded++
				continue
			}
			if len(hosts)+2 > tldMaxNames {
				cut = true
				break sweep
			}
			if control[e] == "" {
				control[e] = randomLabel() + "." + e
				hosts = append(hosts, control[e])
			}
			cands = append(cands, cand{h, e})
			hosts = append(hosts, h)
		}
	}
	quoted := make([]string, len(labels))
	for i, l := range labels {
		quoted[i] = `"` + l + `"`
	}
	o := &tldOutcome{state: "COMPLETED"}
	x.tld = o
	if len(cands) == 0 {
		o.detail = fmt.Sprintf("Nothing to try for %s: under every ending the name is a target of this project already, or excluded.", nameList(quoted))
		return p
	}
	x.step(ctx, "Looking for the domains under other endings")
	started := time.Now()
	results := map[string]tools.Finding{}
	state, res, _, rejected, ran := x.invoke(ctx, p, x.Cfg.ToolTimeout, func(dir string) (tools.Invocation, error) {
		return tools.DnsxLookupInvocation(x.Cfg.BinDir, dir, hosts, x.cfg["dnsx"], "ns")
	}, func(line []byte) bool {
		f, ok := tools.ParseDnsxLine(line)
		if !ok {
			return false
		}
		h, err := scope.CanonicalHost(f.Host)
		if err != nil {
			return false
		}
		results[h] = f
		return true
	})
	o.state, o.res, o.rejected, o.took = state, res, rejected, time.Since(started)
	if !ran {
		o.state = "FAILED"
	}
	if o.state != "COMPLETED" {
		return p // an incomplete sweep adds nothing: half an answer is no evidence
	}
	delegated := func(h string) bool { return len(results[h].Records["NS"]) > 0 }
	var found []string
	wild := map[string]bool{}
	for _, c := range cands {
		if !delegated(c.host) {
			continue
		}
		if delegated(control[c.ending]) {
			wild[c.ending] = true // the ending answers for any name: it proves nothing
			continue
		}
		found = append(found, c.host)
	}
	sort.Strings(found)
	nsOf := func(h string) []string {
		var out []string
		for _, v := range results[h].Records["NS"] {
			out = append(out, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(v), ".")))
		}
		return out
	}
	// What counts as "the project's own name servers": the complete name-server set of a root domain
	// that a person entered. Three things are deliberately left out, because each would let a
	// stranger's domain in:
	//   - a domain this step added itself in an earlier scan (one wrong addition must not vouch for
	//     the next);
	//   - a partial match (two unrelated customers of one DNS provider often share one server name);
	//   - name servers that a registrar or a parking service gives to every customer.
	nsKey := func(h string) string {
		ns := nsOf(h)
		if len(ns) == 0 {
			return ""
		}
		for _, v := range ns {
			if sharedNameServer(v) {
				return ""
			}
		}
		sort.Strings(ns)
		return strings.Join(ns, ",")
	}
	ownNS := map[string]bool{}
	for _, r := range ownRoots {
		if a, err := x.Q.GetAssetByKey(ctx, db.GetAssetByKeyParams{ProjectID: x.project.ID, Type: "root_domain", Value: r}); err == nil {
			var attrs map[string]any
			if json.Unmarshal(a.Attributes, &attrs) == nil && attrs["found_by"] == tldToolID {
				continue
			}
		}
		if k := nsKey(r); k != "" {
			ownNS[k] = true
		}
	}
	sameOnly := true
	if v, set := own["same_owner_only"].(bool); set {
		sameOnly = v
	}
	var others []string // registered, but nothing ties them to this project
	if sameOnly {
		var kept []string
		for _, h := range found {
			if k := nsKey(h); k != "" && ownNS[k] {
				kept = append(kept, h)
			} else {
				others = append(others, h)
			}
		}
		found = kept
	}
	limit := own.Int("max_new")
	if limit < 1 {
		limit = 25
	}
	room := tldMaxTargets - len(st)
	var added, left []string
	for _, h := range found {
		if len(added) >= limit || len(added) >= room {
			left = append(left, h)
			continue
		}
		targetID := uuid.Must(uuid.NewV7())
		if err := x.Q.InsertTarget(ctx, db.InsertTargetParams{ID: targetID, ProjectID: x.project.ID, Type: scope.TypeRootDomain,
			Value: h, IncludeSubdomains: true}); err != nil {
			x.log.Error("could not add a domain found by the TLD brute force as a target", "domain", h, "error", err.Error())
			left = append(left, h)
			continue
		}
		// Should this scan have to start again, the target is taken out with everything else the
		// interrupted run did, and the next run finds and announces the domain as this one does.
		if err := scansnap.NoteAddedTarget(ctx, x.Pool, x.scan.ID, targetID); err != nil {
			x.log.Error("could not note a target added by the TLD brute force", "error", err.Error())
		}
		st = append(st, scope.Target{Type: scope.TypeRootDomain, Value: h, IncludeSubdomains: true})
		added = append(added, h)
	}
	if len(added) > 0 {
		x.scope = scope.New(st, se)
		for _, h := range added {
			attrs := map[string]any{"target": true, "found_by": tldToolID}
			a, _, err := x.ensureAsset(ctx, "root_domain", h, scope.InScope, attrs, false)
			if err != nil {
				x.log.Error("could not store asset", "error", err.Error())
				continue
			}
			x.mergeAttributes(ctx, a, attrs)
			if err := x.Q.UpsertAssetSource(ctx, db.UpsertAssetSourceParams{AssetID: a.ID, ToolID: tldToolID, Provider: ""}); err != nil {
				x.log.Error("could not store asset source", "error", err.Error())
			}
			x.event(ctx, "ASSET_DISCOVERED", "medium", &a, "New domain "+h+" — found by TLD brute force (a name of this project under another ending) and added to the project as a root domain", nil,
				map[string]any{"type": a.Type, "value": h, "scope_status": scope.InScope, "added_as_target": true},
				map[string]any{"module": d.Module, "tool": d.ID, "providers": []string{""}}, "tld-added")
		}
		x.count("tld_domains_added", len(added))
		x.log.Info("TLD brute force added root domains to the project", "tool_id", d.ID, "added", len(added))
		// A change of what the project may scan is recorded like one a person makes.
		details, _ := json.Marshal(map[string]any{"added": added, "tool": d.ID, "scan_id": x.scan.ID.String()})
		if err := x.Q.InsertAuditLog(context.WithoutCancel(ctx), db.InsertAuditLogParams{ID: uuid.Must(uuid.NewV7()), ActorType: "system",
			ActorLabel: "TLD brute force (worker " + x.WorkerID + ")", Action: "project.targets.auto_add", ObjectType: "project",
			ObjectID: x.project.ID.String(), Outcome: "success", Details: details}); err != nil {
			x.log.Error("audit log write failed", "action", "project.targets.auto_add", "error", err.Error())
		}
	}
	o.found = len(added)
	o.detail = fmt.Sprintf("%s tried for %s.", plural(len(control), "ending", "endings"), nameList(quoted))
	if len(found) == 0 && len(others) == 0 {
		o.detail += " No other registered domain with that name was found."
	}
	if len(added) > 0 {
		o.detail += fmt.Sprintf(" %s found and added to this project as root domains: %s. They are scanned from this scan on, like the domains you entered. To keep one out, remove it from the project's targets and add it to the exclusions.",
			plural(len(added), "other registered domain was", "other registered domains were"), nameList(added))
	}
	if len(left) > 0 {
		o.detail += fmt.Sprintf(" %s registered too but not added (at most %d per scan, and %d targets per project): %s.",
			plural(len(left), "more is", "more are"), limit, tldMaxTargets, nameList(left))
	}
	if len(others) > 0 && len(ownNS) == 0 {
		o.detail += fmt.Sprintf(" %s registered, but there is nothing to compare with: the name servers of the domains you entered could not be read, or they are ones a registrar or parking service gives to all its customers. None was added: %s.",
			plural(len(others), "other domain is", "other domains are"), nameList(others))
	} else if len(others) > 0 {
		o.detail += fmt.Sprintf(" %s registered but not on the same set of name servers as a domain you entered, so most likely someone else's, and not added: %s. (The setting \"Add only domains on the project's own name servers\" under Tools decides this.)",
			plural(len(others), "other domain is", "other domains are"), nameList(others))
	}
	if excluded > 0 {
		o.detail += fmt.Sprintf(" %s in the project's exclusions and not asked about.", plural(excluded, "name is", "names are"))
	}
	if len(wild) > 0 {
		o.detail += fmt.Sprintf(" %s for any name and proved nothing.", plural(len(wild), "ending answers", "endings answer"))
	}
	if cut {
		o.detail += fmt.Sprintf(" The list was cut at %d names.", tldMaxNames)
	}
	if strings.Contains(res.Stderr, "failed to resolve") {
		o.detail += " Some queries failed; lower the rate limit or raise the attempts in dnsx's settings if domains are missing."
	}
	return p
}

// sharedNameServers are suffixes of name servers that a registrar, a parking service or a web-site
// builder gives to all of its customers. Two domains on such servers have the same servers without
// having the same owner, so they are never taken as evidence of one. The list is not complete; it
// covers the large ones seen in practice.
var sharedNameServers = []string{
	"afternic.com", "sedoparking.com", "parkingcrew.net", "bodis.com", "dns-parking.com", "above.com", "parklogic.com",
	"dan.com", "undeveloped.com", "hugedomains.com", "namebrightdns.com", "uniregistrymarket.link",
	"registrar-servers.com", "namecheaphosting.com", "domaincontrol.com", "name-services.com", "worldnic.com",
	"hichina.com", "dnspod.net", "googledomains.com", "squarespacedns.com", "wixdns.net", "wordpress.com",
}

func sharedNameServer(ns string) bool {
	for _, s := range sharedNameServers {
		if ns == s || strings.HasSuffix(ns, "."+s) {
			return true
		}
	}
	return false
}

// recordTLD writes the outcome of the sweep to its tool execution row, which exists only now.
func (x *run) recordTLD(ctx context.Context, plans []*plan) {
	for _, p := range plans {
		if p.state != "PENDING" {
			continue // skipped with a reason, recorded already
		}
		o := x.tld
		if o == nil {
			x.finish(ctx, p, "SKIPPED", tools.Result{}, 0, 0, "The step did not run.")
			continue
		}
		bg := context.WithoutCancel(ctx)
		x.startExec(bg, p)
		if err := x.Q.BackdateToolExecution(bg, db.BackdateToolExecutionParams{Seconds: o.took.Seconds(), ID: p.id}); err != nil {
			x.log.Error("could not record when the TLD brute force started", "error", err.Error())
		}
		x.finish(ctx, p, o.state, o.res, o.found, o.rejected, o.detail)
	}
}
