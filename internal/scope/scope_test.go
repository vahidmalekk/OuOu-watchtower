package scope

import (
	"net/netip"
	"strings"
	"testing"
)

func TestCanonicalHost(t *testing.T) {
	ok := map[string]string{
		"Example.COM":           "example.com",
		" api.example.com.":     "api.example.com",
		"bücher.example":        "xn--bcher-kva.example",
		"_dmarc.example.com":    "_dmarc.example.com",
		"a-b.c-d.example.co.uk": "a-b.c-d.example.co.uk",
	}
	for in, want := range ok {
		got, err := CanonicalHost(in)
		if err != nil || got != want {
			t.Errorf("CanonicalHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{"", "localhost", "-rf.example.com", "exa mple.com", "http://example.com", "example.com/path",
		"user@example.com", "192.0.2.1", "a..b.com", "*.example.com", "ex;ample.com", "$(id).example.com",
		"example.com:443", "-d.example.com", "foo-.example.com"}
	for _, in := range bad {
		if got, err := CanonicalHost(in); err == nil {
			t.Errorf("CanonicalHost(%q) = %q; want error", in, got)
		}
	}
}

func TestParseTarget(t *testing.T) {
	cases := []struct{ in, typ, val string }{
		{"example.com", TypeRootDomain, "example.com"},
		{"Example.co.uk.", TypeRootDomain, "example.co.uk"},
		{"api.example.com", TypeSubdomain, "api.example.com"},
		{"acme-lab.test", TypeRootDomain, "acme-lab.test"},
		{"203.0.113.7", TypeIP, "203.0.113.7"},
		{"::ffff:203.0.113.7", TypeIP, "203.0.113.7"},
		{"2001:DB8::0001", TypeIP, "2001:db8::1"},
		{"203.0.113.77/24", TypeCIDR, "203.0.113.0/24"},
		{"203.0.113.7/32", TypeIP, "203.0.113.7"},
		{"2001:db8:abcd::/48", TypeCIDR, "2001:db8:abcd::/48"},
	}
	for _, c := range cases {
		got, err := ParseTarget(c.in)
		if err != nil || got.Type != c.typ || got.Value != c.val {
			t.Errorf("ParseTarget(%q) = %+v, %v; want %s %s", c.in, got, err, c.typ, c.val)
		}
	}
	for _, in := range []string{"", "com", "co.uk", "127.0.0.1", "10.0.0.5", "192.168.1.0/24", "0.0.0.0", "224.0.0.1",
		"169.254.169.254", "203.0.0.0/8", "2001:db8::/32", "not a target", "1.2.3.4/99", "fe80::1", "-oJ"} {
		if got, err := ParseTarget(in); err == nil {
			t.Errorf("ParseTarget(%q) = %+v; want error", in, got)
		}
	}
}

func TestClassification(t *testing.T) {
	s := New(
		[]Target{
			{Type: TypeRootDomain, Value: "example.com", IncludeSubdomains: true},
			{Type: TypeSubdomain, Value: "shop.other.org", IncludeSubdomains: false},
			{Type: TypeSubdomain, Value: "apps.third.net", IncludeSubdomains: true},
			{Type: TypeIP, Value: "203.0.113.7"},
			{Type: TypeCIDR, Value: "198.51.100.0/24"},
		},
		[]Exclusion{{Kind: "domain", Value: "legacy.example.com"}, {Kind: "ip", Value: "198.51.100.9"}, {Kind: "cidr", Value: "198.51.100.128/25"}},
	)
	hosts := map[string]string{
		"example.com":              InScope,
		"api.example.com":          InScope,
		"a.b.c.example.com":        InScope,
		"legacy.example.com":       Excluded, // exclusions win
		"old.legacy.example.com":   Excluded,
		"notexample.com":           OutOfScope, // suffix match must respect label boundaries
		"example.com.evil.net":     OutOfScope,
		"shop.other.org":           InScope,
		"x.shop.other.org":         OutOfScope, // include_subdomains = false
		"other.org":                OutOfScope,
		"x.apps.third.net":         InScope,
		"cdn.provider-example.net": OutOfScope, // a CNAME target at a third party
	}
	for h, want := range hosts {
		if got := s.ClassifyHost(h); got != want {
			t.Errorf("ClassifyHost(%q) = %s; want %s", h, got, want)
		}
	}
	addrs := map[string]string{
		"203.0.113.7":    InScope,
		"203.0.113.8":    OutOfScope, // resolved-to addresses are not authorized by association
		"198.51.100.20":  InScope,
		"198.51.100.9":   Excluded,
		"198.51.100.200": Excluded,
		"192.0.2.1":      OutOfScope,
	}
	for a, want := range addrs {
		if got := s.ClassifyAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("ClassifyAddr(%s) = %s; want %s", a, got, want)
		}
	}
	seeds := s.Seeds()
	if len(seeds) != 2 || seeds[0] != "example.com" || seeds[1] != "apps.third.net" {
		t.Errorf("Seeds() = %v", seeds)
	}
}

func TestExcludedSeedIsNotEnumerated(t *testing.T) {
	s := New([]Target{{Type: TypeRootDomain, Value: "example.com", IncludeSubdomains: true}}, []Exclusion{{Kind: "domain", Value: "example.com"}})
	if len(s.Seeds()) != 0 || len(s.Hosts()) != 0 {
		t.Fatal("an excluded target must never be used as a seed")
	}
}

func TestParseExclusion(t *testing.T) {
	for in, want := range map[string]Exclusion{
		"*.Legacy.example.com": {Kind: "domain", Value: "legacy.example.com"},
		"198.51.100.9":         {Kind: "ip", Value: "198.51.100.9"},
		"198.51.100.200/25":    {Kind: "cidr", Value: "198.51.100.128/25"},
	} {
		if got, err := ParseExclusion(in); err != nil || got != want {
			t.Errorf("ParseExclusion(%q) = %+v, %v", in, got, err)
		}
	}
	if _, err := ParseExclusion("not valid!"); err == nil {
		t.Error("invalid exclusion accepted")
	}
}

func TestExclusionPatterns(t *testing.T) {
	for in, want := range map[string]Exclusion{
		"review-*":                {Kind: "pattern", Value: "review-*"},
		"Review-*.STG.example.com.": {Kind: "pattern", Value: "review-*.stg.example.com"},
		"*-preview.example.com":   {Kind: "pattern", Value: "*-preview.example.com"},
		"pr-**-app":               {Kind: "pattern", Value: "pr-*-app"},
		"*.legacy.example.com":    {Kind: "domain", Value: "legacy.example.com"}, // unchanged meaning
	} {
		if got, err := ParseExclusion(in); err != nil || got != want {
			t.Errorf("ParseExclusion(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"*", "*.*", "a*", "*-*", "re view-*", "review-*;id", "review-$(id)*", ".review-*", "review-*..com", "-rf*/"} {
		if got, err := ParseExclusion(in); err == nil {
			t.Errorf("ParseExclusion(%q) = %+v; want error", in, got)
		}
	}
	match := []struct {
		pattern, host string
		want          bool
	}{
		{"review-*", "review-fix-fetch-markets-in-search.stg.example.com", true},
		{"review-*", "review-1.example.com", true},
		{"review-*", "api.review-22.stg.example.com", true}, // any label
		{"review-*", "review.example.com", false},           // the hyphen is part of the pattern
		{"review-*", "prereview-1.example.com", false},      // a label must start with it
		{"review-*", "www.example.com", false},
		{"review-*.stg.example.com", "review-fix-x.stg.example.com", true},
		{"review-*.stg.example.com", "review-fix-x.prod.example.com", false},
		{"review-*.stg.example.com", "a.review-fix-x.stg.example.com", false}, // whole-name patterns are anchored
		{"*-preview.example.com", "feature-12-preview.example.com", true},
		{"*-preview.example.com", "preview.example.com", false},
		{"pr-*-app", "pr-123-app.example.com", true},
		{"pr-*-app", "pr-app.example.com", false},
		{"*.stg.example.co*", "x.y.stg.example.com", true},
	}
	for _, m := range match {
		if got := MatchPattern(m.pattern, m.host); got != m.want {
			t.Errorf("MatchPattern(%q, %q) = %v; want %v", m.pattern, m.host, got, m.want)
		}
	}
	s := New([]Target{{Type: TypeRootDomain, Value: "example.com", IncludeSubdomains: true}}, []Exclusion{{Kind: "pattern", Value: "review-*"}})
	if s.ClassifyHost("review-fix-fetch-markets-in-search.stg.example.com") != Excluded || s.ClassifyHost("api.stg.example.com") != InScope || s.ClassifyHost("example.com") != InScope {
		t.Error("pattern exclusion not applied by the scope")
	}
}

func TestBarePrefixGetsAHelpfulError(t *testing.T) {
	for _, in := range []string{"review-", "review", "Review-"} {
		_, err := ParseExclusion(in)
		if err == nil || !strings.Contains(err.Error(), "write "+strings.ToLower(in)+"*") {
			t.Errorf("ParseExclusion(%q) error = %v; want a hint to write %s*", in, err, strings.ToLower(in))
		}
	}
	if _, err := ParseExclusion("re view"); err == nil || strings.Contains(err.Error(), "write") {
		t.Errorf("garbage must keep the plain error: %v", err)
	}
}

func TestAddressesOfIPAndRangeTargets(t *testing.T) {
	sc := New([]Target{
		{Type: TypeIP, Value: "203.0.113.50"},
		{Type: TypeIP, Value: "2001:db8::1"},
		{Type: TypeCIDR, Value: "198.51.100.0/29"},
		{Type: TypeCIDR, Value: "203.0.113.48/30"}, // holds the single address above
		{Type: TypeCIDR, Value: "192.0.2.6/31"},    // a point-to-point pair: both addresses are hosts
		{Type: TypeRootDomain, Value: "example.com", IncludeSubdomains: true},
	}, []Exclusion{{Kind: "ip", Value: "198.51.100.3"}, {Kind: "cidr", Value: "198.51.100.4/31"}})
	single, ranged, truncated, v6 := sc.Addresses(0)
	if got := strings.Join(single, ","); got != "203.0.113.50" {
		t.Errorf("single = %s", got)
	}
	// /29: .1-.6 are hosts; .3, .4 and .5 are excluded. /30: .49 and .50, the latter already listed.
	if got := strings.Join(ranged, ","); got != "198.51.100.1,198.51.100.2,198.51.100.6,203.0.113.49,192.0.2.6,192.0.2.7" {
		t.Errorf("ranged = %s", got)
	}
	if truncated || v6 != 1 {
		t.Errorf("truncated=%v ipv6=%d", truncated, v6)
	}
	single, ranged, truncated, _ = sc.Addresses(3)
	if len(single)+len(ranged) != 3 || !truncated {
		t.Errorf("limit 3: %v %v truncated=%v", single, ranged, truncated)
	}
	if s, r, _, _ := New([]Target{{Type: TypeRootDomain, Value: "example.com"}}, nil).Addresses(0); len(s)+len(r) != 0 {
		t.Errorf("a project without address targets: %v %v", s, r)
	}
}
