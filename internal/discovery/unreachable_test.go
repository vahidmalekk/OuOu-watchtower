package discovery_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/watchtower-easm/watchtower/internal/testdb"
)

// A port that one scan does not find, or a site that does not answer once, is not reported as
// closed or gone: the host may only have been unreachable for a moment. It is reported after the
// project's "inactive after" number of scans in a row, and a return in between starts the count over.
func TestAPortOrSiteIsReportedGoneOnlyAfterRepeatedMisses(t *testing.T) {
	h := newHarness(t)
	p := h.project("Flap", 2, 3, []string{"corp.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"web.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n"+
		`{"host":"api.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.5")+rec("web.corp.test", "a", "203.0.113.10")+rec("api.corp.test", "a", "203.0.113.20"))
	const (
		web80  = `{"host":"web.corp.test","ip":"203.0.113.10","port":80,"protocol":"tcp"}` + "\n"
		web443 = `{"host":"web.corp.test","ip":"203.0.113.10","port":443,"protocol":"tcp"}` + "\n"
		api443 = `{"host":"api.corp.test","ip":"203.0.113.20","port":443,"protocol":"tcp"}` + "\n"
		webUp  = `{"input":"web.corp.test","url":"https://web.corp.test","status_code":200,"title":"Web","failed":false}` + "\n"
		apiUp  = `{"input":"api.corp.test","url":"https://api.corp.test","status_code":200,"title":"API","failed":false}` + "\n"
	)
	normal := func() {
		testdb.Put(t, h.bin, "naabu.jsonl", web80+web443+api443)
		testdb.Put(t, h.bin, "httpx.jsonl", webUp+apiUp)
	}
	// web's port 443 is not found and web does not answer; the rest of the project is as before, so
	// this is not a scanner that found nothing at all.
	webDown := func() {
		testdb.Put(t, h.bin, "naabu.jsonl", web80+api443)
		testdb.Put(t, h.bin, "httpx.jsonl", apiUp)
	}
	changes := func(scanID uuid.UUID) []string {
		var out []string
		for _, e := range h.events(p.ID, &scanID, true) {
			if strings.HasPrefix(e, "PORT_") || strings.HasPrefix(e, "HTTP_") {
				out = append(out, e)
			}
		}
		return out
	}
	scan := func(what string) uuid.UUID {
		t.Helper()
		s := h.scan(p.ID)
		if s.State != "COMPLETED" {
			t.Fatalf("%s: %s %s", what, s.State, s.Stats)
		}
		return s.ID
	}
	state := func() string {
		w := h.profile(p.ID, "web.corp.test")
		return fmt.Sprintf("ports=%v up=%v port_misses=%s http_misses=%d", w.Ports, *w.HttpUp, w.PortMisses, w.HttpMisses)
	}

	normal()
	scan("first scan")

	// One scan misses the port and gets no answer: nothing is reported, the last known state stays.
	webDown()
	if ev := changes(scan("one miss")); len(ev) != 0 {
		t.Errorf("one missed scan reported %v", ev)
	}
	if got := state(); got != `ports=[80 443] up=true port_misses={"443": 1} http_misses=1` {
		t.Errorf("after one miss: %s", got)
	}

	// It is back in the next scan: nothing to report either, and the counts start over.
	normal()
	if ev := changes(scan("back again")); len(ev) != 0 {
		t.Errorf("a port and a site that were never reported gone were reported back: %v", ev)
	}
	if got := state(); got != `ports=[80 443] up=true port_misses={} http_misses=0` {
		t.Errorf("after the return: %s", got)
	}

	// Three scans in a row: reported once, at the third.
	webDown()
	for i := 1; i <= 2; i++ {
		if ev := changes(scan(fmt.Sprintf("miss %d of 3", i))); len(ev) != 0 {
			t.Errorf("miss %d of 3 reported %v", i, ev)
		}
	}
	third := scan("miss 3 of 3")
	wantEq(t, "the third miss in a row", changes(third), []string{"HTTP_STATUS_CHANGED web.corp.test", "PORT_CLOSED web.corp.test"})
	if got := state(); got != `ports=[80] up=false port_misses={} http_misses=0` {
		t.Errorf("after three misses: %s", got)
	}
	var closed, down string
	h.pool.QueryRow(t.Context(), "SELECT summary FROM events WHERE scan_id = $1 AND type = 'PORT_CLOSED'", third).Scan(&closed)
	h.pool.QueryRow(t.Context(), "SELECT summary FROM events WHERE scan_id = $1 AND type = 'HTTP_STATUS_CHANGED'", third).Scan(&down)
	if closed != "Port 443 is no longer open on web.corp.test (not found by 3 scans in a row)" || down != "web.corp.test stopped answering HTTP (was 200; no answer in 3 scans in a row)" {
		t.Errorf("summaries: %q / %q", closed, down)
	}
	// A fourth miss says nothing more.
	if ev := changes(scan("still gone")); len(ev) != 0 {
		t.Errorf("reported again: %v", ev)
	}

	// When it really comes back, that is a change and is reported at once.
	normal()
	wantEq(t, "the return after a reported closure", changes(scan("really back")), []string{"HTTP_STATUS_CHANGED web.corp.test", "PORT_OPENED web.corp.test"})

	// A project set to "inactive after 1" reports on the first miss, as before.
	q := h.project("Strict", 2, 1, []string{"corp.test"}, nil, nil)
	if s := h.scan(q.ID); s.State != "COMPLETED" {
		t.Fatalf("strict project, first scan: %s", s.State)
	}
	webDown()
	s := h.scan(q.ID)
	var got []string
	for _, e := range h.events(q.ID, &s.ID, true) {
		if strings.HasPrefix(e, "PORT_") || strings.HasPrefix(e, "HTTP_") {
			got = append(got, e)
		}
	}
	wantEq(t, "a project that reports on the first miss", got, []string{"HTTP_STATUS_CHANGED web.corp.test", "PORT_CLOSED web.corp.test"})
}
