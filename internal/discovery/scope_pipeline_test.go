package discovery_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/testdb"
)

// Scope safety of the scan pipeline, from the re-check of 17 December 2026 (report 05). Each test
// failed before its change.

// A name the project excluded is not tried by the DNS brute force either (PL-05).
func TestBruteForceDoesNotTryExcludedNames(t *testing.T) {
	h := newHarness(t)
	p := h.project("BruteExcl", 1, 3, []string{"brute.test"}, []string{"dev.brute.test", "review-*"}, nil)
	if _, err := h.q.UpdateTool(context.Background(), db.UpdateToolParams{Enabled: true,
		Config: []byte(`{"use_builtin": false, "custom_words": ["dev", "review-a", "review-b", "ok"]}`), ID: "dnsx-bruteforce"}); err != nil {
		t.Fatal(err)
	}
	testdb.Put(t, h.bin, "records.jsonl", rec("brute.test", "a", "192.0.2.1"))
	s := h.scan(p.ID)
	ex := h.execs(s.ID)["dnsx-bruteforce:brute.test"]
	if ex.State != "COMPLETED" || !strings.Contains(ex.Detail, "1 words tried") || !strings.Contains(ex.Detail, "3 left out") {
		t.Errorf("brute force with excluded names: %s %q", ex.State, ex.Detail)
	}
	// Every word excluded: nothing is asked.
	h.q.UpdateTool(context.Background(), db.UpdateToolParams{Enabled: true, Config: []byte(`{"use_builtin": false, "custom_words": ["dev"]}`), ID: "dnsx-bruteforce"})
	s = h.scan(p.ID)
	if ex := h.execs(s.ID)["dnsx-bruteforce:brute.test"]; ex.State != "SKIPPED" {
		t.Errorf("only excluded words: %s %q", ex.State, ex.Detail)
	}
}

// A name server whose address is in the project's exclusions is not asked anything (report 05, N2).
func TestANameServerInTheExclusionsIsNotAsked(t *testing.T) {
	h := newHarness(t)
	port := testdb.FakeNameServer(t, "own.test")
	h.runner.Cfg.AllowInternalProbe = true // the stand-in name server is on a loopback address
	h.runner.Cfg.NameServerPort = port
	p := h.project("NSExcl", 1, 3, []string{"own.test"}, []string{"127.0.0.1"}, nil)
	testdb.Put(t, h.bin, "records.jsonl", rec("own.test", "a", "192.0.2.1", "ns", "ns1.own.test")+rec("ns1.own.test", "a", "127.0.0.1"))
	testdb.Put(t, h.bin, "brute.jsonl", rec("www.own.test", "a", "192.0.2.10"))
	if s := h.scan(p.ID); s.State != "COMPLETED" && s.State != "PARTIALLY_COMPLETED" {
		t.Fatalf("scan: %s %s", s.State, s.Stats)
	}
	argv, _ := os.ReadFile(filepath.Join(h.bin, "dnsx.argv"))
	if strings.Contains(string(argv), "127.0.0.1:") {
		t.Errorf("an excluded name server was asked:\n%s", argv)
	}
}

// When the question about made-up names fails, nothing tells real names from a wildcard's answers:
// the guessing steps do not run (report 05, N4). They used to store every name that resolved.
func TestGuessingStopsWhenTheWildcardCheckFails(t *testing.T) {
	h := newHarness(t)
	p := h.project("WildFail", 1, 3, []string{"wild.test"}, nil, nil)
	testdb.Put(t, h.bin, "wildcard.fail", "1")
	testdb.Put(t, h.bin, "records.jsonl", rec("wild.test", "a", "192.0.2.1")+rec("www.wild.test", "a", "192.0.2.2"))
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"www.wild.test","input":"wild.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "brute.jsonl", rec("anything.wild.test", "a", "192.0.2.99"))
	testdb.Put(t, h.bin, "alterx.txt", "www2.wild.test\n")
	s := h.scan(p.ID)
	ex := h.execs(s.ID)
	if b := ex["dnsx-bruteforce:wild.test"]; b.State != "SKIPPED" || !strings.Contains(b.Detail, "wildcard") {
		t.Errorf("brute force after a failed wildcard check: %s %q", b.State, b.Detail)
	}
	hosts := h.assets(p.ID, "subdomain")
	if _, ok := hosts["anything.wild.test"]; ok {
		t.Error("a name guessed by brute force was stored although the wildcard check had failed")
	}
	if _, ok := hosts["www.wild.test"]; !ok {
		t.Error("a name from a passive source must still be stored")
	}
	if s.State != "PARTIALLY_COMPLETED" {
		t.Errorf("scan state %s", s.State)
	}
}

// A host that did not resolve in this scan is not probed on the address it had before (PL-03).
// Its old address may belong to someone else by now.
func TestAHostThatDidNotResolveIsNotProbedOnItsOldAddress(t *testing.T) {
	h := newHarness(t)
	p := h.project("Stale", 2, 3, []string{"corp.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"old.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n"+`{"host":"www.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "192.0.2.1")+rec("old.corp.test", "a", "198.51.100.7")+rec("www.corp.test", "a", "198.51.100.8"))
	testdb.Put(t, h.bin, "naabu.jsonl", `{"host":"old.corp.test","ip":"198.51.100.7","port":22,"protocol":"tcp"}`+"\n"+`{"host":"www.corp.test","ip":"198.51.100.8","port":443,"protocol":"tcp"}`+"\n")
	if s := h.scan(p.ID); s.State != "COMPLETED" {
		t.Fatalf("first scan: %s %s", s.State, s.Stats)
	}
	// The name gives no answer now (no address, and no "no such name" either).
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "192.0.2.1")+rec("www.corp.test", "a", "198.51.100.8"))
	s := h.scan(p.ID)
	for _, f := range []string{"naabu.targets", "httpx.targets"} {
		b, _ := os.ReadFile(filepath.Join(h.bin, f))
		if strings.Contains(string(b), "198.51.100.7") || strings.Contains(string(b), "old.corp.test") {
			t.Errorf("%s holds the host that did not resolve:\n%s", f, b)
		}
		if !strings.Contains(string(b), "198.51.100.8") && !strings.Contains(string(b), "www.corp.test") {
			t.Errorf("%s lacks the host that did resolve:\n%s", f, b)
		}
	}
	if n := h.one("SELECT count(*) FROM events WHERE scan_id = $1 AND type = 'PORT_CLOSED'", s.ID); n != 0 {
		t.Errorf("a port was reported closed on a host that was not scanned")
	}
	if got := h.profile(p.ID, "old.corp.test").PortsSkipped; !strings.Contains(got, "did not resolve") {
		t.Errorf("the reason the host was not probed: %q", got)
	}
}
