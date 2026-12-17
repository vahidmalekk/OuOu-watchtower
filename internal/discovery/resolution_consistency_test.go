package discovery_test

import (
	"context"
	"strings"
	"testing"

	"github.com/watchtower-easm/watchtower/internal/testdb"
)

// Consistency of what a resolution stores (re-check of 17 December 2026, reports 01 and 05:
// F13, PL-08). Each test failed before its change.

// A host whose answer is incomplete keeps the addresses it had: an incomplete answer is no evidence
// that they are gone (F13). It used to be stored with no address at all, and so dropped out of every
// probing step of the scan.
func TestAnIncompleteAnswerKeepsTheStoredAddresses(t *testing.T) {
	h := newHarness(t)
	port := testdb.FakeNameServer(t, "own.test")
	h.runner.Cfg.AllowInternalProbe = true
	h.runner.Cfg.NameServerPort = port
	p := h.project("Partial", 2, 3, []string{"own.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"shop.own.test","input":"own.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("own.test", "a", "192.0.2.1", "ns", "ns1.own.test")+rec("ns1.own.test", "a", "127.0.0.1")+
		rec("shop.own.test", "cname", "shops.provider.example", "a", "198.51.100.7"))
	testdb.Put(t, h.bin, "records.auth.jsonl", rec("own.test", "a", "192.0.2.1")+rec("shop.own.test", "cname", "shops.provider.example", "a", "198.51.100.7"))
	if s := h.scan(p.ID); s.State != "COMPLETED" {
		t.Fatalf("first scan: %s %s", s.State, s.Stats)
	}
	if got := strings.Join(h.profile(p.ID, "shop.own.test").Ips, ","); got != "198.51.100.7" {
		t.Fatalf("addresses after the first scan: %q", got)
	}
	// The own name server answers with the alias only, and the resolver does not answer this time.
	testdb.Put(t, h.bin, "records.auth.jsonl", rec("own.test", "a", "192.0.2.1")+rec("shop.own.test", "cname", "shops.provider.example"))
	testdb.Put(t, h.bin, "records.jsonl", rec("own.test", "a", "192.0.2.1", "ns", "ns1.own.test")+rec("ns1.own.test", "a", "127.0.0.1"))
	h.scan(p.ID)
	if got := strings.Join(h.profile(p.ID, "shop.own.test").Ips, ","); got != "198.51.100.7" {
		t.Errorf("addresses after an incomplete answer: %q, want the stored 198.51.100.7", got)
	}
}

// One address change is one event, and it says what happened (PL-08). When a host gains an address
// while the old one is still being confirmed as gone, it used to read "now resolves to new, old
// (was old)", and a second event followed when the old one was confirmed gone.
func TestAnAddressChangeReadsAsWhatHappened(t *testing.T) {
	h := newHarness(t)
	p := h.project("Move", 1, 2, []string{"corp.test"}, nil, nil)
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"api.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "192.0.2.1")+rec("api.corp.test", "a", "198.51.100.1"))
	h.scan(p.ID)
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "192.0.2.1")+rec("api.corp.test", "a", "198.51.100.2"))
	s2 := h.scan(p.ID)
	s3 := h.scan(p.ID)
	summaries := func(scan string) string {
		return h.text(`SELECT COALESCE(string_agg(summary, ' | ' ORDER BY id), '') FROM events WHERE type = 'IP_ADDRESS_CHANGED' AND scan_id::text = $1`, scan)
	}
	if got := summaries(s2.ID.String()); !strings.Contains(got, "also resolves to 198.51.100.2") {
		t.Errorf("first scan after the move: %q", got)
	}
	if got := summaries(s3.ID.String()); !strings.Contains(got, "no longer resolves to 198.51.100.1") {
		t.Errorf("scan that confirms the old address gone: %q", got)
	}
	_ = context.Background()
}
