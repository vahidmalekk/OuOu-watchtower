package discovery_test

import (
	"strings"
	"testing"

	"github.com/watchtower-easm/watchtower/internal/testdb"
)

// A zone below the domain answers for any name (*.stg.shop.test) while the domain itself does not.
// Names guessed under that zone must not be stored just because they resolve.
func TestGuessedNamesUnderAWildcardSubZoneAreDiscarded(t *testing.T) {
	h := newHarness(t)
	p := h.project("Nested", 1, 3, []string{"shop.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"www.shop.test","input":"shop.test","sources":["crtsh"]}`+"\n"+
		`{"host":"api.stg.shop.test","input":"shop.test","sources":["crtsh"]}`+"\n")
	// Only stg.shop.test answers for made-up names; shop.test itself does not.
	testdb.Put(t, h.bin, "wildcard.jsonl", `{"host":"HOST","a":["192.0.2.200"],"cname":["stg.shop.test"],"status_code":"NOERROR"}`+"\n")
	testdb.Put(t, h.bin, "wildcard.zones", "stg.shop.test\n")
	// What alterx builds: two names that only get the zone's wildcard answer (one of them a level
	// deeper; too few for the rule that needs three guesses on one address), one name in that zone
	// with an address of its own, and one outside the zone.
	testdb.Put(t, h.bin, "alterx.txt", "0-api.stg.shop.test\n0.api.stg.shop.test\nweb.stg.shop.test\nreal.shop.test\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "203.0.113.1")+rec("www.shop.test", "a", "203.0.113.2")+
		rec("api.stg.shop.test", "a", "192.0.2.200")+
		rec("0-api.stg.shop.test", "a", "192.0.2.200", "cname", "stg.shop.test")+rec("0.api.stg.shop.test", "a", "192.0.2.200")+
		rec("web.stg.shop.test", "a", "203.0.113.50")+rec("real.shop.test", "a", "203.0.113.9"))

	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s", s.State, s.Stats)
	}
	hosts := h.assets(p.ID, "subdomain")
	for _, name := range []string{"0-api.stg.shop.test", "0.api.stg.shop.test"} {
		if _, ok := hosts[name]; ok {
			t.Errorf("%s was stored although its zone answers for any name", name)
		}
	}
	// A name with an address of its own is real, inside the wildcard zone or not.
	for _, name := range []string{"web.stg.shop.test", "real.shop.test"} {
		if a, ok := hosts[name]; !ok || a.Verification != "verified" {
			t.Errorf("%s: %+v", name, a)
		}
	}
	// A name a passive source reported is kept as before.
	if _, ok := hosts["api.stg.shop.test"]; !ok {
		t.Error("api.stg.shop.test, reported by a passive source, was dropped")
	}
	e := h.execs(s.ID)["alterx:shop.test"]
	if e.State != "COMPLETED" || e.Findings != 2 || !strings.Contains(e.Detail, "2 new names exist.") ||
		!strings.Contains(e.Detail, "2 more resolved but only match") {
		t.Errorf("alterx step: %s findings=%d %q", e.State, e.Findings, e.Detail)
	}
	if !strings.Contains(string(s.Stats), `"wildcard_filtered": 2`) && !strings.Contains(string(s.Stats), `"wildcard_filtered":2`) {
		t.Errorf("scan statistics do not count the discarded names: %s", s.Stats)
	}
	// Made-up names were asked about in the zones the hits sit in, not in the domain again for this.
	probes := map[string]int{}
	for _, q := range strings.Fields(h.file("dnsx.queried")) {
		if strings.HasPrefix(q, "wt-") {
			probes[q[strings.Index(q, ".")+1:]]++
		}
	}
	if probes["stg.shop.test"] != 2 || probes["api.stg.shop.test"] != 2 {
		t.Errorf("made-up names asked per zone: %v, want 2 in stg.shop.test and 2 in api.stg.shop.test", probes)
	}
	for _, ev := range h.events(p.ID, &s.ID, false) {
		if strings.Contains(ev, "0-api.stg") || strings.Contains(ev, "0.api.stg") {
			t.Errorf("a discarded name was announced: %s", ev)
		}
	}
}

// A name in the project's exclusions is never asked about, also when a guessing step proposes it.
func TestGuessedNamesInTheExclusionsAreNeverQueried(t *testing.T) {
	h := newHarness(t)
	p := h.project("ExclGuess", 1, 3, []string{"shop.test"}, []string{"dev.shop.test"}, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"www.shop.test","input":"shop.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "alterx.txt", "dev.shop.test\nold.dev.shop.test\nwww2.shop.test\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "203.0.113.1")+rec("www.shop.test", "a", "203.0.113.2")+
		rec("www2.shop.test", "a", "203.0.113.3")+rec("dev.shop.test", "a", "203.0.113.4")+rec("old.dev.shop.test", "a", "203.0.113.5"))
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s", s.State, s.Stats)
	}
	for _, q := range strings.Fields(h.file("dnsx.queried")) {
		if q == "old.dev.shop.test" {
			t.Errorf("%s was asked about although dev.shop.test is excluded", q)
		}
	}
	hosts := h.assets(p.ID, "subdomain")
	if _, ok := hosts["old.dev.shop.test"]; ok {
		t.Error("an excluded name proposed by alterx was stored")
	}
	if a, ok := hosts["www2.shop.test"]; !ok || a.Verification != "verified" {
		t.Errorf("www2.shop.test: %+v", a)
	}
}
