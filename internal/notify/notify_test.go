package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/watchtower-easm/watchtower/internal/store/db"
)

func TestMatches(t *testing.T) {
	cases := []struct {
		types []string
		min   string
		typ   string
		sev   string
		want  bool
	}{
		{nil, "low", "ASSET_DISCOVERED", "medium", true},
		{nil, "low", "ASSET_DISCOVERED", "info", false}, // below minimum severity
		{nil, "info", "ASSET_VERIFIED", "info", false},  // not in the default set
		{nil, "info", "SCAN_COMPLETED", "info", false},
		{[]string{"SCAN_COMPLETED"}, "info", "SCAN_COMPLETED", "info", true},
		{[]string{"IP_ADDRESS_CHANGED"}, "low", "ASSET_DISCOVERED", "high", false},
		{nil, "high", "IP_ADDRESS_CHANGED", "medium", false},
		{nil, "low", "SCAN_FAILED", "high", true},
	}
	for _, c := range cases {
		if got := Matches(c.types, c.min, "medium", c.typ, c.sev); got != c.want {
			t.Errorf("Matches(%v,%s,%s,%s) = %v", c.types, c.min, c.typ, c.sev, got)
		}
	}
}

// Vulnerabilities follow the channel's own threshold, whatever its event selection and minimum severity say.
func TestMatchesVulnerabilityThreshold(t *testing.T) {
	cases := []struct {
		vulnMin, typ, sev string
		want              bool
	}{
		{"medium", "VULNERABILITY_FOUND", "medium", true},
		{"medium", "VULNERABILITY_FOUND", "low", false},
		{"high", "VULNERABILITY_FOUND", "critical", true},
		{"high", "VULNERABILITY_RESOLVED", "medium", false},
		{"info", "VULNERABILITY_FOUND", "info", true},
		{"off", "VULNERABILITY_FOUND", "critical", false},
	}
	for _, c := range cases {
		// event selection excludes everything and the general minimum is critical: neither may matter
		if got := Matches([]string{"SCAN_FAILED"}, "critical", c.vulnMin, c.typ, c.sev); got != c.want {
			t.Errorf("vuln threshold %s, %s %s = %v", c.vulnMin, c.typ, c.sev, got)
		}
	}
}

func TestScanDigestAttachesNucleiReportToNewSubdomains(t *testing.T) {
	a, b, c, old := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	events := []db.ListEventsRow{ // newest first
		{Type: "VULNERABILITY_FOUND", Severity: "high", AssetID: &old, AssetValue: "old.example.com", Summary: "High: Exposed .git — https://old.example.com/.git/config"},
		{Type: "VULNERABILITY_FOUND", Severity: "critical", AssetID: &a, AssetValue: "a.example.com", Summary: "Critical: RCE — https://a.example.com"},
		{Type: "ASSET_DISCOVERED", AssetID: &c, Summary: "New subdomain c.example.com — found by subfinder"},
		{Type: "ASSET_DISCOVERED", AssetID: &b, Summary: "New subdomain b.example.com — found by subfinder"},
		{Type: "ASSET_DISCOVERED", AssetID: &a, Summary: "New subdomain a.example.com — found by subfinder"},
	}
	reports := map[uuid.UUID]HostReport{
		a: {Checked: true, Findings: []string{"[critical] RCE — https://a.example.com", "[info] nginx version — https://a.example.com"}},
		b: {Checked: true},
		c: {},
	}
	got := ScanDigest("Example", "COMPLETED", time.Date(2026, 12, 7, 11, 45, 0, 0, time.UTC), events, reports)
	want := "WATCHTOWER | 4 changes in Example\nScan finished 2026-12-07 11:45 UTC (completed)\n\n🚨 ALERTS (4)\n\n" +
		"Vulnerabilities found (1)\n- High: Exposed .git — https://old.example.com/.git/config\n\n" +
		"New assets (3)\n- New subdomain a.example.com — found by subfinder\n  Nuclei: 2 finding(s)\n    [critical] RCE — https://a.example.com\n    [info] nginx version — https://a.example.com\n" +
		"- New subdomain b.example.com — found by subfinder\n  Nuclei: no findings\n" +
		"- New subdomain c.example.com — found by subfinder\n  Nuclei: not checked (no web server answered, or the check did not finish)"
	if got != want {
		t.Errorf("digest:\n%s\n--- want:\n%s", got, want)
	}
}

func TestScanDigest(t *testing.T) {
	events := []db.ListEventsRow{ // newest first, as the query returns them
		{Type: "IP_ADDRESS_CHANGED", Summary: "api.example.com now resolves to 192.0.2.99 (was 192.0.2.20)"},
		{Type: "ASSET_DISCOVERED", Summary: "New subdomain b.example.com — found by subfinder (crtsh)"},
		{Type: "ASSET_DISCOVERED", Summary: "New subdomain a.example.com — found by subfinder (crtsh)"},
	}
	got := ScanDigest("Example", "COMPLETED", time.Date(2026, 12, 7, 11, 45, 0, 0, time.UTC), events, nil)
	want := "WATCHTOWER | 3 changes in Example\nScan finished 2026-12-07 11:45 UTC (completed)\n\n🚨 ALERTS (3)\n\nIP address changes (1)\n- api.example.com now resolves to 192.0.2.99 (was 192.0.2.20)\n\nNew assets (2)\n- New subdomain a.example.com — found by subfinder (crtsh)\n- New subdomain b.example.com — found by subfinder (crtsh)"
	if got != want {
		t.Errorf("digest:\n%s\n--- want:\n%s", got, want)
	}
	var many []db.ListEventsRow
	for i := 0; i < 100; i++ {
		many = append(many, db.ListEventsRow{Type: "ASSET_DISCOVERED", Summary: "x"})
	}
	long := ScanDigest("P", "COMPLETED", time.Now(), many, nil)
	if !strings.Contains(long, "… and 70 more") || strings.Count(long, "\n") > 40 {
		t.Errorf("long digests must be truncated:\n%s", long)
	}
}

func TestPolicyBlocksInternalDestinations(t *testing.T) {
	p := &Policy{}
	for _, a := range []string{"127.0.0.1", "::1", "10.1.2.3", "172.16.5.5", "192.168.1.1", "169.254.169.254", "fe80::1",
		"fd00::1", "0.0.0.0", "100.64.0.1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "224.0.0.1", "64:ff9b::a00:1"} {
		if err := p.Permitted(netip.MustParseAddr(a)); err == nil {
			t.Errorf("%s must be blocked", a)
		}
	}
	for _, a := range []string{"93.184.216.34", "2606:4700::1111", "149.154.167.220"} {
		if err := p.Permitted(netip.MustParseAddr(a)); err != nil {
			t.Errorf("%s must be allowed: %v", a, err)
		}
	}
	allow, err := ParseAllow("10.20.0.0/16, 192.168.7.0/24")
	if err != nil {
		t.Fatal(err)
	}
	p.Allow = allow
	if p.Permitted(netip.MustParseAddr("10.20.3.4")) != nil || p.Permitted(netip.MustParseAddr("10.21.0.1")) == nil {
		t.Error("allow-list not applied precisely")
	}
	if _, err := ParseAllow("nonsense"); err == nil {
		t.Error("bad allow-list accepted")
	}
}

func TestSendEnforcesPolicyAndNeverFollowsRedirects(t *testing.T) {
	var got struct {
		Path string
		Body map[string]any
	}
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Path = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got.Body)
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/hooks/abc", http.StatusFound)
		case "/fail":
			w.WriteHeader(503)
		case "/botBADTOKEN/sendMessage":
			w.WriteHeader(401)
			w.Write([]byte(`{"ok":false,"description":"Unauthorized"}`))
		default:
			w.WriteHeader(200)
		}
	}))
	defer internal.Close()
	ctx := context.Background()

	// Default policy: the test server is on loopback and over plain HTTP, so it must be refused.
	strict := Settings{Policy: &Policy{}, Timeout: 3 * time.Second}
	if _, err := Send(ctx, strict, "mattermost", internal.URL+"/hooks/abc", nil, "hi"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("plain HTTP must be blocked: %v", err)
	}
	httpOnly := Settings{Policy: &Policy{AllowHTTP: true}, Timeout: 3 * time.Second}
	res, err := Send(ctx, httpOnly, "mattermost", internal.URL+"/hooks/abc", nil, "hi")
	if err == nil || !strings.Contains(err.Error(), "loopback") || res.Retry || got.Path != "" {
		t.Fatalf("loopback destination must be blocked before any request is sent: %v %+v path=%q", err, res, got.Path)
	}
	// A hostname that resolves to an internal address is blocked too (checked after resolution).
	if _, err := Send(ctx, httpOnly, "webhook", strings.Replace(internal.URL, "127.0.0.1", "localhost", 1)+"/x", nil, "hi"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("hostname resolving to loopback must be blocked: %v", err)
	}

	// With an explicit administrator allow-list the same destination works.
	lab := Settings{Policy: &Policy{AllowHTTP: true, Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}, Timeout: 3 * time.Second,
		TelegramAPIBase: internal.URL}
	res, err = Send(ctx, lab, "mattermost", internal.URL+"/hooks/abc", nil, "hello")
	if err != nil || res.StatusCode != 200 || got.Path != "/hooks/abc" || !strings.Contains(got.Body["text"].(string), "hello") {
		t.Fatalf("mattermost delivery: %v %+v %+v", err, res, got)
	}
	res, err = Send(ctx, lab, "telegram", "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef", map[string]any{"chat_id": "-100123"}, "hello")
	if err != nil || got.Path != "/bot123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef/sendMessage" || got.Body["chat_id"] != "-100123" || got.Body["text"] != "hello" {
		t.Fatalf("telegram delivery: %v %+v", err, got)
	}
	res, err = Send(ctx, lab, "mattermost", internal.URL+"/redirect", nil, "x")
	if err == nil || res.StatusCode != 302 || res.Retry || !strings.Contains(err.Error(), "redirects are not followed") {
		t.Fatalf("redirect must not be followed: %v %+v", err, res)
	}
	res, err = Send(ctx, lab, "mattermost", internal.URL+"/fail", nil, "x")
	if err == nil || !res.Retry {
		t.Fatalf("5xx must be retryable: %v %+v", err, res)
	}
	res, err = Send(ctx, lab, "telegram", "BADTOKEN", map[string]any{"chat_id": "1"}, "x")
	if err == nil || res.Retry || strings.Contains(err.Error(), "BADTOKEN") || !strings.Contains(err.Error(), "Unauthorized") {
		t.Fatalf("4xx must not be retried and the token must not appear in the error: %v %+v", err, res)
	}
	// Connection errors must not leak the secret-bearing URL either.
	internal.Close()
	_, err = Send(ctx, lab, "telegram", "123456:SECRETSECRETSECRETSECRETSECRETSEC", map[string]any{"chat_id": "1"}, "x")
	if err == nil || strings.Contains(err.Error(), "SECRETSECRET") {
		t.Fatalf("secret leaked in connection error: %v", err)
	}
}

func TestValidateDestination(t *testing.T) {
	ok := func(kind, secret string, cfg map[string]any) {
		t.Helper()
		if errs := ValidateDestination(kind, secret, cfg, false); len(errs) != 0 {
			t.Errorf("%s %q rejected: %v", kind, secret, errs)
		}
	}
	bad := func(kind, secret string, cfg map[string]any) {
		t.Helper()
		if errs := ValidateDestination(kind, secret, cfg, false); len(errs) == 0 {
			t.Errorf("%s %q %v accepted", kind, secret, cfg)
		}
	}
	ok("mattermost", "https://chat.example.com/hooks/abc123", nil)
	ok("telegram", "123456789:TESTtestTESTtestTESTtestTESTtestTES", map[string]any{"chat_id": "-1001234567890"})
	ok("telegram", "123456789:TESTtestTESTtestTESTtestTESTtestTES", map[string]any{"chat_id": "@my_channel"})
	bad("mattermost", "http://chat.example.com/hooks/abc", nil)
	bad("mattermost", "https://user:pw@chat.example.com/hooks/abc", nil)
	bad("mattermost", "file:///etc/passwd", nil)
	bad("mattermost", "chat.example.com/hooks", nil)
	bad("webhook", "gopher://x", nil)
	bad("telegram", "not-a-token", map[string]any{"chat_id": "1"})
	bad("telegram", "123456789:TESTtestTESTtestTESTtestTESTtestTES/../../x", map[string]any{"chat_id": "1"})
	bad("telegram", "123456789:TESTtestTESTtestTESTtestTESTtestTES", map[string]any{"chat_id": "abc"})
	bad("telegram", "123456789:TESTtestTESTtestTESTtestTESTtestTES", map[string]any{})
	// A channel that sends to the people who start the bot needs no fixed chat; a wrong one is still refused.
	ok("telegram", "123456789:TESTtestTESTtestTESTtestTESTtestTES", map[string]any{"subscribers": true})
	ok("telegram", "123456789:TESTtestTESTtestTESTtestTESTtestTES", map[string]any{"subscribers": true, "chat_id": "-100"})
	bad("telegram", "123456789:TESTtestTESTtestTESTtestTESTtestTES", map[string]any{"subscribers": true, "chat_id": "abc"})
	bad("telegram", "123456789:TESTtestTESTtestTESTtestTESTtestTES", map[string]any{"subscribers": "true"})
	bad("pager", "https://x.example.com", nil)
}

func TestBackoff(t *testing.T) {
	if Backoff(1) != 30*time.Second || Backoff(2) != time.Minute || Backoff(4) != 4*time.Minute || Backoff(50) != 30*time.Minute {
		t.Errorf("backoff: %v %v %v %v", Backoff(1), Backoff(2), Backoff(4), Backoff(50))
	}
}

func TestScanDigestListsAlertsFirst(t *testing.T) {
	events := []db.ListEventsRow{ // newest first
		{Type: "TOOL_FAILED", Summary: "subfinder (example.com) did not complete: failed"},
		{Type: "ASSET_DISCOVERED", Summary: "New subdomain new.example.com — found by crtsh"},
		{Type: "HTTP_STATUS_CHANGED", Summary: "shop.example.com now returns HTTP 403 (was 200)"},
		{Type: "VULNERABILITY_FOUND", Summary: "[high] Exposed admin panel on https://a.example.com"},
		{Type: "DNS_RECORD_REMOVED", Summary: "DNS record removed: old.example.com A 192.0.2.7"},
		{Type: "IP_ADDRESS_CHANGED", Summary: "api.example.com now resolves to 192.0.2.99 (was 192.0.2.20)"},
		{Type: "PORT_OPENED", Summary: "Port 8443 is now open on api.example.com (usually https-alt)"},
	}
	got := ScanDigest("Example", "PARTIALLY_COMPLETED", time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC), events, nil)
	want := "WATCHTOWER | 7 changes in Example\nScan finished 2026-12-10 09:00 UTC (partially completed)\n" +
		"\n🚨 ALERTS (5)\n" +
		"\nPorts opened (1)\n- Port 8443 is now open on api.example.com (usually https-alt)\n" +
		"\nIP address changes (1)\n- api.example.com now resolves to 192.0.2.99 (was 192.0.2.20)\n" +
		"\nVulnerabilities found (1)\n- [high] Exposed admin panel on https://a.example.com\n" +
		"\nHTTP status changes (1)\n- shop.example.com now returns HTTP 403 (was 200)\n" +
		"\nNew assets (1)\n- New subdomain new.example.com — found by crtsh\n" +
		"\nOTHER CHANGES (2)\n" +
		"\nDNS records removed (1)\n- DNS record removed: old.example.com A 192.0.2.7\n" +
		"\nTool failures (1)\n- subfinder (example.com) did not complete: failed"
	if got != want {
		t.Errorf("digest:\n%s\n--- want:\n%s", got, want)
	}
	// Without alerts there is no alert heading and no "other" heading either.
	quiet := ScanDigest("Example", "COMPLETED", time.Now(), events[4:5], nil)
	if strings.Contains(quiet, "ALERTS") || strings.Contains(quiet, "OTHER CHANGES") || !strings.Contains(quiet, "DNS records removed (1)") {
		t.Errorf("digest without alerts:\n%s", quiet)
	}
	// Every alert kind maps to a known event type.
	for _, k := range AlertKinds {
		if typeTitles[k.Type] == "" || !IsAlertType(k.Type) {
			t.Errorf("alert kind %s has no event type title", k.Kind)
		}
	}
}

// Reserved ranges that are not "private" in Go's sense but must not be reached by a notification or
// an AI request either: documentation and benchmark ranges, "this network", the reserved class E
// space, the old site-local IPv6 range, and IPv6 forms that carry an IPv4 address (6to4, Teredo,
// IPv4-compatible, local NAT64). (Re-check of 17 December 2026, report 04: W-19.)
func TestPolicyBlocksReservedRanges(t *testing.T) {
	p := &Policy{}
	for _, a := range []string{"0.1.2.3", "192.0.0.8", "192.0.2.10", "198.18.0.1", "198.51.100.7", "203.0.113.50", "240.0.0.1", "255.255.255.255",
		"fec0::1", "2002:7f00:1::1", "2001:0:4136:e378::1", "2001:db8::1", "64:ff9b:1::a00:1", "::127.0.0.1", "::10.0.0.1"} {
		if err := p.Permitted(netip.MustParseAddr(a)); err == nil {
			t.Errorf("%s must be blocked", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "1.1.1.1", "2606:4700::1111", "2a00:1450:4001::1"} {
		if err := p.Permitted(netip.MustParseAddr(a)); err != nil {
			t.Errorf("%s must be allowed: %v", a, err)
		}
	}
}
