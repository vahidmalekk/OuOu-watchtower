package discovery_test

import (
	"context"
	"testing"

	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/testdb"
)

// A finding is resolved only by checks that could have found it (re-check of 17 December 2026,
// report 05: PL-06 and N5). Each test failed before its change.

func findingProject(t *testing.T, h *harness) (db.Project, string) {
	t.Helper()
	p := h.project("Evidence", 3, 2, []string{"corp.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"web.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.5")+rec("web.corp.test", "a", "203.0.113.10"))
	testdb.Put(t, h.bin, "httpx.jsonl", `{"input":"web.corp.test","url":"http://web.corp.test","status_code":200,"failed":false}`+"\n")
	testdb.Put(t, h.bin, "nuclei.jsonl", nucleiLine("web.corp.test", "http://web.corp.test", "exposed-config", "Exposed configuration file", "medium"))
	if s := h.scan(p.ID); s.State != "COMPLETED" {
		t.Fatalf("first scan: %s %s", s.State, s.Stats)
	}
	if n := h.one(`SELECT count(*) FROM vulnerabilities WHERE template_id = 'exposed-config' AND status = 'open'`); n != 1 {
		t.Fatalf("the finding was not stored (%d)", n)
	}
	return p, "exposed-config"
}

// The project narrows its checks to high and critical: a medium finding is no longer looked for,
// so its absence says nothing. It used to be counted as missed and resolved after two scans.
func TestAFindingThatWasNotLookedForIsNotResolved(t *testing.T) {
	h := newHarness(t)
	p, id := findingProject(t, h)
	if err := h.q.SetProjectVulnPolicy(context.Background(), db.SetProjectVulnPolicyParams{ID: p.ID,
		Policy: []byte(`{"severities":["high","critical"],"include_tags":[],"exclude_tags":[],"allow_intrusive":false}`)}); err != nil {
		t.Fatal(err)
	}
	testdb.Put(t, h.bin, "nuclei.jsonl", "")
	for i := 0; i < 3; i++ {
		h.scan(p.ID)
	}
	if got := h.text(`SELECT status || ' misses=' || misses FROM vulnerabilities WHERE template_id = $1`, id); got != "open misses=0" {
		t.Errorf("a medium finding after three checks for high and critical only: %s", got)
	}
	// Looked for again, and not found: now it is resolved as before.
	if err := h.q.SetProjectVulnPolicy(context.Background(), db.SetProjectVulnPolicyParams{ID: p.ID,
		Policy: []byte(`{"severities":["medium","high","critical"],"include_tags":[],"exclude_tags":[],"allow_intrusive":false}`)}); err != nil {
		t.Fatal(err)
	}
	h.scan(p.ID)
	h.scan(p.ID)
	if got := h.text(`SELECT status FROM vulnerabilities WHERE template_id = $1`, id); got != "resolved" {
		t.Errorf("checked twice without it: %s", got)
	}
}

// The same for a template the operator switched off.
func TestAFindingOfASwitchedOffTemplateIsNotResolved(t *testing.T) {
	h := newHarness(t)
	p, id := findingProject(t, h)
	if _, err := h.q.UpdateTool(context.Background(), db.UpdateToolParams{ID: "nuclei", Enabled: true, Config: []byte(`{"exclude_templates":["exposed-config"]}`)}); err != nil {
		t.Fatal(err)
	}
	testdb.Put(t, h.bin, "nuclei.jsonl", "")
	for i := 0; i < 3; i++ {
		h.scan(p.ID)
	}
	if got := h.text(`SELECT status || ' misses=' || misses FROM vulnerabilities WHERE template_id = $1`, id); got != "open misses=0" {
		t.Errorf("a finding of a switched-off template: %s", got)
	}
}

// The web server stops answering for a scan or two (an outage, or the scanner is blocked). Until
// the repeated-miss rule confirms that it is down it still counts as up, and the vulnerability
// check used to run against it, find nothing, and count every finding of the host as missed.
func TestAFindingIsNotCountedAsMissedWhileItsHostDoesNotAnswer(t *testing.T) {
	h := newHarness(t)
	p, id := findingProject(t, h)
	h.exec("UPDATE projects SET inactive_after_misses = 3 WHERE id = $1", p.ID)
	testdb.Put(t, h.bin, "httpx.jsonl", "") // no answer: the fake reports a failed probe
	testdb.Put(t, h.bin, "nuclei.jsonl", "")
	s2 := h.scan(p.ID)
	s3 := h.scan(p.ID)
	if got := h.text(`SELECT status || ' misses=' || misses FROM vulnerabilities WHERE template_id = $1`, id); got != "open misses=0" {
		t.Errorf("after two scans in which the host did not answer: %s (http_misses %s; nuclei: %q / %q)", got,
			h.text(`SELECT http_misses::text FROM host_profiles hp JOIN assets a ON a.id = hp.asset_id WHERE a.value = 'web.corp.test'`),
			h.execs(s2.ID)["nuclei:check for vulnerabilities"].Detail, h.execs(s3.ID)["nuclei:check for vulnerabilities"].Detail)
	}
	if got := h.profile(p.ID, "web.corp.test").VulnDetail; got == "" {
		t.Error("the host's assessment does not say why it was not checked")
	}
}

// The same when only this host stops answering while others still do (the probe itself worked).
func TestAFindingIsNotCountedAsMissedWhileOnlyItsHostDoesNotAnswer(t *testing.T) {
	h := newHarness(t)
	p := h.project("Evidence2", 3, 3, []string{"corp.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"web.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n"+`{"host":"api.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.5")+rec("web.corp.test", "a", "203.0.113.10")+rec("api.corp.test", "a", "203.0.113.11"))
	up := `{"input":"api.corp.test","url":"https://api.corp.test","status_code":200,"failed":false}` + "\n"
	testdb.Put(t, h.bin, "httpx.jsonl", up+`{"input":"web.corp.test","url":"http://web.corp.test","status_code":200,"failed":false}`+"\n")
	testdb.Put(t, h.bin, "nuclei.jsonl", nucleiLine("web.corp.test", "http://web.corp.test", "exposed-config", "Exposed configuration file", "medium"))
	if s := h.scan(p.ID); s.State != "COMPLETED" {
		t.Fatalf("first scan: %s %s", s.State, s.Stats)
	}
	testdb.Put(t, h.bin, "httpx.jsonl", up) // web.corp.test gives no answer now; api still does
	testdb.Put(t, h.bin, "nuclei.jsonl", "")
	h.scan(p.ID)
	h.scan(p.ID)
	if got := h.text(`SELECT status || ' misses=' || misses FROM vulnerabilities WHERE template_id = 'exposed-config'`); got != "open misses=0" {
		t.Errorf("after two scans in which only its host did not answer: %s", got)
	}
	if got := h.profile(p.ID, "web.corp.test").VulnDetail; got != "did not answer HTTP in the latest probe" {
		t.Errorf("why the host was not checked: %q", got)
	}
}
