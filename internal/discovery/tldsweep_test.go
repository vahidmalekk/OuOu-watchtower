package discovery_test

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/testdb"
)

const tldStep = "tld-bruteforce:look for the domains under other endings"

// targets returns the project's targets as "type value", sorted.
func (h *harness) targets(projectID uuid.UUID) []string {
	h.t.Helper()
	rows, err := h.q.ListTargets(context.Background(), projectID)
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.Type+" "+r.Value)
	}
	sort.Strings(out)
	return out
}

// commonEndingsOnly keeps the replayed dnsx fast: about 150 endings instead of about 2,000.
func (h *harness) tldConfig(cfg string) {
	h.t.Helper()
	if _, err := h.q.UpdateTool(context.Background(), db.UpdateToolParams{Enabled: true, Config: []byte(cfg), ID: "tld-bruteforce"}); err != nil {
		h.t.Fatal(err)
	}
}

func TestTLDBruteForceAddsFoundDomainsAndScansThem(t *testing.T) {
	h := newHarness(t)
	h.tldConfig(`{"all_endings": false}`)
	p := h.project("TLD", 1, 3, []string{"shop.test"}, nil, map[string]bool{"tld-bruteforce": true})
	// Subfinder knows a name under the domain that is about to be found.
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"www.shop.dev","input":"shop.dev","sources":["crtsh"]}`+"\n")
	// shop.dev and shop.co.uk are registered on the name servers the project's own domain uses.
	// shop.net is registered too, but on someone else's name servers. shop.io only has an address
	// record in this replay, which is not what a registered domain looks like.
	records := rec("shop.test", "a", "203.0.113.1", "ns", "ns1.registrar.test,ns2.registrar.test") + rec("shop.dev", "ns", "NS2.registrar.test.,ns1.registrar.test", "a", "203.0.113.7") +
		rec("shop.co.uk", "ns", "ns1.registrar.test,ns2.registrar.test") + rec("shop.app", "ns", "ns1.registrar.test,ns9.elsewhere.test") + rec("www.shop.dev", "a", "203.0.113.8") + rec("shop.io", "a", "203.0.113.9") +
		rec("shop.net", "ns", "ns1.parking.test,ns2.parking.test")
	testdb.Put(t, h.bin, "records.jsonl", records)

	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s", s.State, s.Stats)
	}
	wantEq(t, "targets after the first scan", h.targets(p.ID), []string{"root_domain shop.co.uk", "root_domain shop.dev", "root_domain shop.test"})
	ex := h.execs(s.ID)
	e := ex[tldStep]
	if e.State != "COMPLETED" || e.Findings != 2 || e.Seq != 1 || e.ToolVersion != "1.3.1" ||
		!strings.Contains(e.Detail, `tried for "shop".`) ||
		!strings.Contains(e.Detail, "2 other registered domains were found and added to this project as root domains: shop.co.uk, shop.dev.") ||
		!strings.Contains(e.Detail, "2 other domains are registered but not on the same set of name servers as a domain you entered, so most likely someone else's, and not added: shop.app, shop.net.") {
		t.Errorf("TLD step: %s findings=%d seq=%d version=%q %q", e.State, e.Findings, e.Seq, e.ToolVersion, e.Detail)
	}
	if e.StartedAt == nil || e.FinishedAt == nil || e.StartedAt.After(*e.FinishedAt) {
		t.Errorf("TLD step times: %v %v", e.StartedAt, e.FinishedAt)
	}
	// The whole scan was planned for the found domains too, in this same scan.
	for _, step := range []string{"subfinder:shop.dev", "subfinder:shop.co.uk", "dnsx-bruteforce:shop.dev", "alterx:shop.dev", "subfinder:shop.test"} {
		if st := ex[step].State; st != "COMPLETED" && st != "SKIPPED" {
			t.Errorf("step %s: state %q, want it planned and run", step, st)
		}
	}
	if st := ex["subfinder:shop.dev"].State; st != "COMPLETED" {
		t.Errorf("subfinder for the found domain: %q", st)
	}
	roots := h.assets(p.ID, "root_domain")
	if a := roots["shop.dev"]; a.ScopeStatus != "in_scope" || a.Verification != "verified" || !strings.Contains(string(a.Attributes), `"found_by": "tld-bruteforce"`) {
		t.Errorf("shop.dev: %+v %s", a, a.Attributes)
	}
	if a, ok := roots["shop.co.uk"]; !ok || a.ScopeStatus != "in_scope" {
		t.Errorf("shop.co.uk: %+v", a)
	}
	if _, ok := roots["shop.io"]; ok {
		t.Error("shop.io was stored although it has no name servers")
	}
	if _, ok := roots["shop.net"]; ok || ex["subfinder:shop.net"].State != "" {
		t.Error("shop.net was stored or scanned although it is on someone else's name servers")
	}
	// One name server in common is not enough: customers of one DNS provider often share one.
	if _, ok := roots["shop.app"]; ok || ex["subfinder:shop.app"].State != "" {
		t.Error("shop.app was stored or scanned although it shares only one of two name servers")
	}
	if a := h.assets(p.ID, "subdomain")["www.shop.dev"]; a.ScopeStatus != "in_scope" || a.Verification != "verified" {
		t.Errorf("www.shop.dev, a subdomain of the found domain: %+v", a)
	}
	if src := h.sources(p.ID, "shop.dev"); !strings.Contains(src, "tld-bruteforce/") {
		t.Errorf("shop.dev sources: %s", src)
	}
	all := strings.Join(h.events(p.ID, &s.ID, false), "\n")
	if !strings.Contains(all, "ASSET_DISCOVERED shop.dev") || !strings.Contains(all, "ASSET_DISCOVERED shop.co.uk") {
		t.Errorf("events of scan 1:\n%s", all)
	}
	if n := h.one(`SELECT count(*) FROM audit_logs WHERE action = 'project.targets.auto_add' AND actor_type = 'system' AND object_id = $1
		AND details->'added' = '["shop.co.uk", "shop.dev"]'::jsonb`, p.ID.String()); n != 1 {
		t.Errorf("audit entries for the added targets: %d, want 1", n)
	}
	// Every candidate was asked about once, with a made-up name of the same ending beside it.
	asked := map[string]int{}
	controls := 0
	for _, q := range strings.Fields(h.file("dnsx.queried")) {
		asked[q]++
		if strings.HasPrefix(q, "wt-") && strings.HasSuffix(q, ".dev") && strings.Count(q, ".") == 1 {
			controls++
		}
	}
	if controls != 1 || asked["shop.com"] != 1 {
		t.Errorf("control names under .dev: %d, shop.com asked %d times; want 1 and 1", controls, asked["shop.com"])
	}

	// A second scan finds nothing new and announces nothing again.
	s2 := h.scan(p.ID)
	if e := h.execs(s2.ID)[tldStep]; e.State != "COMPLETED" || e.Findings != 0 || strings.Contains(e.Detail, "added to this project") || !strings.Contains(e.Detail, "not added: shop.app, shop.net.") {
		t.Errorf("second run: %s findings=%d %q", e.State, e.Findings, e.Detail)
	}
	wantEq(t, "targets after the second scan", h.targets(p.ID), []string{"root_domain shop.co.uk", "root_domain shop.dev", "root_domain shop.test"})
	for _, ev := range h.events(p.ID, &s2.ID, true) {
		if strings.HasPrefix(ev, "ASSET_DISCOVERED") {
			t.Errorf("announced again: %s", ev)
		}
	}

	// A domain registered later is found by a later scan, added, and announced as a change.
	testdb.Put(t, h.bin, "records.jsonl", records+rec("shop.org", "ns", "ns2.registrar.test,ns1.registrar.test", "a", "203.0.113.20"))
	s3 := h.scan(p.ID)
	if e := h.execs(s3.ID)[tldStep]; e.Findings != 1 || !strings.Contains(e.Detail, "1 other registered domain was found and added to this project as root domains: shop.org.") {
		t.Errorf("third run: findings=%d %q", e.Findings, e.Detail)
	}
	if !contains(h.targets(p.ID), "root_domain shop.org") || !contains(h.events(p.ID, &s3.ID, true), "ASSET_DISCOVERED shop.org") {
		t.Errorf("shop.org: targets %v, events %v", h.targets(p.ID), h.events(p.ID, &s3.ID, true))
	}
	if st := h.execs(s3.ID)["subfinder:shop.org"].State; st != "COMPLETED" {
		t.Errorf("subfinder for shop.org in the scan that found it: %q", st)
	}
}

// A domain this step added itself must not vouch for the next one, and name servers that a registrar
// or parking service gives to everybody prove nothing.
func TestTLDBruteForceComparesOnlyWithDomainsAPersonEntered(t *testing.T) {
	h := newHarness(t)
	h.tldConfig(`{"all_endings": false}`)
	p := h.project("Own", 1, 3, []string{"shop.test"}, nil, map[string]bool{"tld-bruteforce": true})
	own := rec("shop.test", "a", "203.0.113.1", "ns", "ns1.registrar.test,ns2.registrar.test")
	testdb.Put(t, h.bin, "records.jsonl", own+rec("shop.dev", "ns", "ns1.registrar.test,ns2.registrar.test"))
	if s := h.scan(p.ID); s.State != "COMPLETED" || !contains(h.targets(p.ID), "root_domain shop.dev") {
		t.Fatalf("first scan: %s, targets %v", s.State, h.targets(p.ID))
	}
	// shop.dev, which the step added, now sits on other name servers, and shop.xyz is on those too.
	testdb.Put(t, h.bin, "records.jsonl", own+rec("shop.dev", "ns", "ns1.elsewhere.test,ns2.elsewhere.test")+rec("shop.xyz", "ns", "ns1.elsewhere.test,ns2.elsewhere.test"))
	s := h.scan(p.ID)
	if e := h.execs(s.ID)[tldStep]; e.Findings != 0 || !strings.Contains(e.Detail, "not added: shop.xyz.") {
		t.Errorf("a domain on the name servers of an auto-added domain: findings=%d %q", e.Findings, e.Detail)
	}
	if contains(h.targets(p.ID), "root_domain shop.xyz") {
		t.Error("shop.xyz was added on the word of a domain the step had added itself")
	}

	// The project's own domain is on a parking service's name servers: every parked domain is.
	park := h.project("Park", 1, 3, []string{"deal.test"}, nil, map[string]bool{"tld-bruteforce": true})
	testdb.Put(t, h.bin, "records.jsonl", rec("deal.test", "a", "203.0.113.1", "ns", "ns1.afternic.com,ns2.afternic.com")+
		rec("deal.dev", "ns", "ns1.afternic.com,ns2.afternic.com"))
	s = h.scan(park.ID)
	if e := h.execs(s.ID)[tldStep]; e.Findings != 0 || !strings.Contains(e.Detail, "gives to all its customers") || !strings.Contains(e.Detail, "deal.dev") {
		t.Errorf("shared name servers: findings=%d %q", e.Findings, e.Detail)
	}
	wantEq(t, "targets of a project on shared name servers", h.targets(park.ID), []string{"root_domain deal.test"})
}

func TestTLDBruteForceRunsOnlyWhenTickedAndRespectsItsLimits(t *testing.T) {
	h := newHarness(t)
	h.tldConfig(`{"all_endings": false}`)
	records := rec("shop.test", "a", "203.0.113.1", "ns", "ns1.registrar.test") + rec("shop.dev", "ns", "ns1.registrar.test") + rec("shop.co.uk", "ns", "ns1.registrar.test") +
		rec("shop.net", "ns", "ns1.parking.test")
	testdb.Put(t, h.bin, "records.jsonl", records)
	queried := func(name string) bool {
		for _, q := range strings.Fields(h.file("dnsx.queried")) {
			if q == name {
				return true
			}
		}
		return false
	}

	// Not ticked: the step is no part of the scan, nothing is asked and nothing is added.
	off := h.project("Off", 1, 3, []string{"shop.test"}, nil, nil)
	s := h.scan(off.ID)
	if _, planned := h.execs(s.ID)[tldStep]; planned || queried("shop.dev") || s.State != "COMPLETED" {
		t.Errorf("not ticked: planned=%v asked=%v scan=%s", planned, queried("shop.dev"), s.State)
	}
	wantEq(t, "targets of a project that did not tick it", h.targets(off.ID), []string{"root_domain shop.test"})

	// Ticked in a passive-only project: DNS queries are not permitted there.
	passive := h.project("Passive", 0, 3, []string{"shop.test"}, nil, map[string]bool{"tld-bruteforce": true})
	s = h.scan(passive.ID)
	if _, planned := h.execs(s.ID)[tldStep]; planned || queried("shop.dev") {
		t.Errorf("passive-only project: planned=%v asked=%v", planned, queried("shop.dev"))
	}

	// An excluded domain is never asked about and never added.
	testdb.Put(t, h.bin, "dnsx.queried", "")
	ex := h.project("Excl", 1, 3, []string{"shop.test"}, []string{"shop.dev"}, map[string]bool{"tld-bruteforce": true})
	s = h.scan(ex.ID)
	e := h.execs(s.ID)[tldStep]
	if queried("shop.dev") || e.Findings != 1 || !strings.Contains(e.Detail, "1 name is in the project's exclusions and not asked about.") {
		t.Errorf("excluded domain: asked=%v findings=%d %q", queried("shop.dev"), e.Findings, e.Detail)
	}
	wantEq(t, "targets with an exclusion", h.targets(ex.ID), []string{"root_domain shop.co.uk", "root_domain shop.test"})

	// At most max_new domains are added in one scan; the rest are named, not scanned.
	h.tldConfig(`{"all_endings": false, "max_new": 1}`)
	lim := h.project("Limit", 1, 3, []string{"shop.test"}, nil, map[string]bool{"tld-bruteforce": true})
	s = h.scan(lim.ID)
	e = h.execs(s.ID)[tldStep]
	if e.Findings != 1 || !strings.Contains(e.Detail, "1 more is registered too but not added (at most 1 per scan, and 500 targets per project): shop.dev.") {
		t.Errorf("limit: findings=%d %q", e.Findings, e.Detail)
	}
	wantEq(t, "targets under the limit", h.targets(lim.ID), []string{"root_domain shop.co.uk", "root_domain shop.test"})
	if _, planned := h.execs(s.ID)["subfinder:shop.dev"]; planned {
		t.Error("a domain that was not added was scanned")
	}

	// With the ownership check switched off, every registered domain with the name is added.
	h.tldConfig(`{"all_endings": false, "same_owner_only": false}`)
	anyOwner := h.project("Any", 1, 3, []string{"shop.test"}, nil, map[string]bool{"tld-bruteforce": true})
	s = h.scan(anyOwner.ID)
	if e := h.execs(s.ID)[tldStep]; e.Findings != 3 || strings.Contains(e.Detail, "other name servers") {
		t.Errorf("ownership check off: findings=%d %q", e.Findings, e.Detail)
	}
	wantEq(t, "targets with the ownership check off", h.targets(anyOwner.ID), []string{"root_domain shop.co.uk", "root_domain shop.dev", "root_domain shop.net", "root_domain shop.test"})

	// The project's own name servers cannot be read: nothing can be compared, nothing is added.
	h.tldConfig(`{"all_endings": false}`)
	testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "203.0.113.1")+rec("shop.dev", "ns", "ns1.registrar.test"))
	blind := h.project("Blind", 1, 3, []string{"shop.test"}, nil, map[string]bool{"tld-bruteforce": true})
	s = h.scan(blind.ID)
	if e := h.execs(s.ID)[tldStep]; e.Findings != 0 || !strings.Contains(e.Detail, "there is nothing to compare with") {
		t.Errorf("own name servers unknown: findings=%d %q", e.Findings, e.Detail)
	}
	wantEq(t, "targets when the own name servers are unknown", h.targets(blind.ID), []string{"root_domain shop.test"})
	testdb.Put(t, h.bin, "records.jsonl", records)

	// A project without a root domain has no name to look for.
	h.tldConfig(`{"all_endings": false}`)
	sub := h.project("Sub", 1, 3, []string{"app.corp.test"}, nil, map[string]bool{"tld-bruteforce": true})
	s = h.scan(sub.ID)
	if e := h.execs(s.ID)[tldStep]; e.State != "SKIPPED" || !strings.Contains(e.Detail, "no root domain among its targets") || s.State != "COMPLETED" {
		t.Errorf("no root domain: %s %q scan=%s", e.State, e.Detail, s.State)
	}

	// An ending that answers for any name proves nothing: the made-up name has name servers too.
	testdb.Put(t, h.bin, "wildcard.jsonl", `{"host":"HOST","ns":["ns.any.test"],"status_code":"NOERROR"}`+"\n")
	wild := h.project("Wild", 1, 3, []string{"shop.test"}, nil, map[string]bool{"tld-bruteforce": true})
	s = h.scan(wild.ID)
	e = h.execs(s.ID)[tldStep]
	if e.Findings != 0 || !strings.Contains(e.Detail, "3 endings answer for any name and proved nothing.") {
		t.Errorf("endings that answer for any name: findings=%d %q", e.Findings, e.Detail)
	}
	wantEq(t, "targets when the endings answer for any name", h.targets(wild.ID), []string{"root_domain shop.test"})

	// A sweep that did not complete adds nothing.
	testdb.Put(t, h.bin, "wildcard.jsonl", "")
	testdb.Put(t, h.bin, "dnsx.fail", "1")
	bad := h.project("Bad", 1, 3, []string{"shop.test"}, nil, map[string]bool{"tld-bruteforce": true})
	s = h.scan(bad.ID)
	if e := h.execs(s.ID)[tldStep]; e.State != "FAILED" || e.Findings != 0 {
		t.Errorf("failing dnsx: %s findings=%d", e.State, e.Findings)
	}
	wantEq(t, "targets after a failed sweep", h.targets(bad.ID), []string{"root_domain shop.test"})
}
