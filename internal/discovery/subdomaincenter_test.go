package discovery_test

import (
	"context"
	"strings"
	"testing"

	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/testdb"
)

// Subdomain Center: a passive source, queried directly. Off unless a project ticks it.
func TestSubdomainCenterFindsSubdomains(t *testing.T) {
	h := newHarness(t)
	on := map[string]bool{"subdomaincenter": true}
	p := h.project("Center", 1, 3, []string{"corp.test"}, []string{"skip.corp.test"}, on)
	// What the service returns: names under the domain, one of them twice and in capitals, a wildcard,
	// an excluded name, a name of another domain, and something that is no host name.
	testdb.Put(t, h.bin, "subdomaincenter.json", `["www.corp.test","API.corp.test","api.corp.test","*.wild.corp.test","skip.corp.test","mail.other.test","not a host!!"]`)
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.1")+rec("www.corp.test", "a", "203.0.113.2")+rec("api.corp.test", "a", "203.0.113.3"))
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s", s.State, s.Stats)
	}
	if q := h.file("subdomaincenter.query"); q != "domain=corp.test" {
		t.Errorf("query sent: %q", q)
	}
	e := h.execs(s.ID)["subdomaincenter:corp.test"]
	if e.State != "COMPLETED" || e.Findings != 4 || e.Rejected != 1 || !strings.Contains(e.Detail, "7 names in the answer, 4 accepted") {
		t.Errorf("step: %s findings=%d rejected=%d %q", e.State, e.Findings, e.Rejected, e.Detail)
	}
	hosts := h.assets(p.ID, "subdomain")
	for _, name := range []string{"www.corp.test", "api.corp.test"} {
		if a, ok := hosts[name]; !ok || a.Verification != "verified" {
			t.Errorf("%s: %+v", name, a)
		}
		if src := h.sources(p.ID, name); !strings.Contains(src, "subdomaincenter/subdomain.center") {
			t.Errorf("%s sources: %s", name, src)
		}
	}
	if a, ok := hosts["wild.corp.test"]; !ok || a.Verification != "unverified" {
		t.Errorf("wild.corp.test (from the wildcard entry, does not resolve): %+v", a)
	}
	if a := hosts["skip.corp.test"]; a.ScopeStatus != "excluded" {
		t.Errorf("skip.corp.test: %+v", a)
	}
	if _, ok := hosts["mail.other.test"]; ok {
		t.Error("a name of another domain was stored")
	}

	// The service is down: the step fails, the scan is partial, and nothing is taken for gone.
	testdb.Put(t, h.bin, "subdomaincenter.fail", "1")
	if _, err := h.q.UpdateTool(context.Background(), db.UpdateToolParams{Enabled: true, Config: []byte(`{"attempts": 1}`), ID: "subdomaincenter"}); err != nil {
		t.Fatal(err)
	}
	s2 := h.scan(p.ID)
	if e := h.execs(s2.ID)["subdomaincenter:corp.test"]; e.State != "FAILED" || s2.State != "PARTIALLY_COMPLETED" || !strings.Contains(e.Detail, "HTTP status 503") {
		t.Errorf("service down: step %s, scan %s, %q", e.State, s2.State, e.Detail)
	}
	if a := h.assets(p.ID, "subdomain")["www.corp.test"]; a.Status != "active" || a.MissedChecks != 0 {
		t.Errorf("www.corp.test after an outage of the source: %+v", a)
	}
	testdb.Put(t, h.bin, "subdomaincenter.fail", "")

	// An answer that is not a list of names is a failure, not "no subdomains".
	testdb.Put(t, h.bin, "subdomaincenter.json", `{"error":"rate limited"}`)
	s3 := h.scan(p.ID)
	if e := h.execs(s3.ID)["subdomaincenter:corp.test"]; e.State != "FAILED" || !strings.Contains(e.Detail, "something other than a JSON list") {
		t.Errorf("unexpected answer: %s %q", e.State, e.Detail)
	}

	// A project that did not tick it does not ask the service at all.
	testdb.Put(t, h.bin, "subdomaincenter.query", "")
	off := h.project("NoCenter", 1, 3, []string{"quiet.test"}, nil, nil)
	s4 := h.scan(off.ID)
	if _, planned := h.execs(s4.ID)["subdomaincenter:quiet.test"]; planned || h.file("subdomaincenter.query") != "" {
		t.Error("the service was asked although the project did not tick the tool")
	}
}
