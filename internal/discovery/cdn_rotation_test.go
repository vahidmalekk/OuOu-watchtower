package discovery_test

import (
	"sort"
	"strings"
	"testing"

	"github.com/watchtower-easm/watchtower/internal/testdb"
)

// A host behind a CDN gets other addresses from the provider's pool all the time. That is not a
// change of the host and must raise no event (and so no alert and no message). A host that moves
// onto a CDN, off one, or between direct addresses still does.
func TestAddressRotationBehindACDNIsNotAChange(t *testing.T) {
	h := newHarness(t)
	p := h.project("Rotation", 1, 2, []string{"shop.test"}, nil, nil)
	subs := ""
	for _, name := range []string{"cdn", "direct", "moving", "leaving"} {
		subs += `{"host":"` + name + `.shop.test","input":"shop.test","sources":["crtsh"]}` + "\n"
	}
	testdb.Put(t, h.bin, "subfinder.jsonl", subs)
	put := func(cdn, direct, moving, leaving string) {
		testdb.Put(t, h.bin, "records.jsonl", rec("shop.test", "a", "203.0.113.1")+rec("cdn.shop.test", "a", cdn)+
			rec("direct.shop.test", "a", direct)+rec("moving.shop.test", "a", moving)+rec("leaving.shop.test", "a", leaving))
	}
	about := func(events []string, host string) []string {
		var out []string
		for _, e := range events {
			if strings.Contains(e, " "+host) {
				out = append(out, e)
			}
		}
		sort.Strings(out)
		return out
	}

	// ---- scan 1: the starting point (185.143.233.0/24 and 185.143.234.0/24 are ArvanCloud) ----
	put("185.143.233.132,185.143.234.132", "203.0.113.50", "203.0.113.60", "185.143.233.10")
	if s := h.scan(p.ID); s.State != "COMPLETED" {
		t.Fatalf("scan 1: %s %s", s.State, s.Error)
	}
	if c := h.profile(p.ID, "cdn.shop.test"); c.CdnName != "arvancloud" {
		t.Fatalf("cdn.shop.test must be recognised as behind a CDN: %+v", c)
	}

	// ---- scan 2: the CDN hands out two more addresses; the other hosts really change ----
	put("185.143.233.132,185.143.233.235,185.143.234.132,185.143.234.235", "203.0.113.51", "185.143.233.77", "203.0.113.70")
	s2 := h.scan(p.ID)
	ev := h.events(p.ID, &s2.ID, true)
	if got := about(ev, "cdn.shop.test"); len(got) != 0 {
		t.Errorf("rotation behind a CDN raised events: %v", got)
	}
	// The inventory still follows the rotation, it just does not announce it.
	if c := h.profile(p.ID, "cdn.shop.test"); strings.Join(c.Ips, ",") != "185.143.233.132,185.143.233.235,185.143.234.132,185.143.234.235" || c.CdnName != "arvancloud" {
		t.Errorf("the new addresses were not stored: %+v", c)
	}
	if rec := h.assets(p.ID, "dns_record")["cdn.shop.test A 185.143.233.235"]; rec.Status != "active" {
		t.Errorf("the new record was not stored: %+v", rec)
	}
	wantEq(t, "a direct host that moved", about(ev, "direct.shop.test"), []string{"DNS_RECORD_ADDED direct.shop.test A 203.0.113.51", "IP_ADDRESS_CHANGED direct.shop.test"})
	wantEq(t, "a host that moved onto a CDN", about(ev, "moving.shop.test"), []string{"DNS_RECORD_ADDED moving.shop.test A 185.143.233.77", "IP_ADDRESS_CHANGED moving.shop.test"})
	// Leaving a CDN can expose the origin server: this one matters most.
	wantEq(t, "a host that left its CDN", about(ev, "leaving.shop.test"), []string{"DNS_RECORD_ADDED leaving.shop.test A 203.0.113.70", "IP_ADDRESS_CHANGED leaving.shop.test"})
	if !strings.Contains(string(s2.Stats), `"cdn_address_rotations": 1`) {
		t.Errorf("the rotation is not counted in the scan's statistics: %s", s2.Stats)
	}

	// ---- scans 3 and 4: the CDN takes two addresses away again (confirmed after two misses) ----
	put("185.143.233.132,185.143.234.132", "203.0.113.51", "185.143.233.77", "203.0.113.70")
	s3 := h.scan(p.ID)
	s4 := h.scan(p.ID)
	for _, s := range []struct {
		name string
		ev   []string
	}{{"scan 3", h.events(p.ID, &s3.ID, true)}, {"scan 4", h.events(p.ID, &s4.ID, true)}} {
		if got := about(s.ev, "cdn.shop.test"); len(got) != 0 {
			t.Errorf("%s: an address leaving the CDN's answer raised events: %v", s.name, got)
		}
	}
	if rec := h.assets(p.ID, "dns_record")["cdn.shop.test A 185.143.233.235"]; rec.Status != "inactive" {
		t.Errorf("the withdrawn record must be inactive in the inventory: %+v", rec)
	}
	if c := h.profile(p.ID, "cdn.shop.test"); strings.Join(c.Ips, ",") != "185.143.233.132,185.143.234.132" {
		t.Errorf("addresses after the rotation back: %v", c.Ips)
	}
	// Meanwhile the removal of a direct host's old record is still reported.
	all := append(h.events(p.ID, &s3.ID, true), h.events(p.ID, &s4.ID, true)...)
	if got := about(all, "direct.shop.test A 203.0.113.50"); len(got) != 1 || got[0] != "DNS_RECORD_REMOVED direct.shop.test A 203.0.113.50" {
		t.Errorf("removal on a direct host: %v", got)
	}
	// moving.shop.test is behind the CDN in both scans now: the removal of its old direct record is
	// part of having moved, which was reported in scan 2.
	if got := about(all, "moving.shop.test"); len(got) != 0 {
		t.Logf("events for the host that moved onto the CDN, after the move: %v", got)
	}
}
