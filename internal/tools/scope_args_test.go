package tools

import (
	"strings"
	"testing"
)

// A web probe or a vulnerability check must not reach an address the project excluded, nor an
// internal address, whatever a host resolves to at the moment the program asks and wherever a
// redirect points. The pinned programs enforce this themselves when told (httpx -deny; Nuclei -eh
// and -lna, see tmp/evidence/tools/httpx-nuclei-help.txt of the v1.0 review). These tests pin the
// arguments; before 17 December 2026 httpx got a deny list only while following redirects, without
// the project's exclusions, and Nuclei got neither.

func argOf(args []string, flag string) (string, bool) {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1], true
		}
	}
	return "", false
}

func TestHttpxAlwaysDeniesExcludedAndInternalAddresses(t *testing.T) {
	excluded := []string{"203.0.113.64/26", "198.51.100.7"}
	for _, follow := range []bool{true, false} {
		cfg, _ := Validate(httpxDescriptor, map[string]any{"follow_redirects": follow})
		inv, err := HttpxInvocation("/b", t.TempDir(), []string{"web.example.com"}, cfg, nil, false, excluded)
		if err != nil {
			t.Fatal(err)
		}
		deny, ok := argOf(inv.Args, "-deny")
		if !ok {
			t.Fatalf("follow_redirects=%v: no deny list: %v", follow, inv.Args)
		}
		for _, r := range append([]string{"10.0.0.0/8", "127.0.0.0/8", "fc00::/7"}, excluded...) {
			if !strings.Contains(","+deny+",", ","+r+",") {
				t.Errorf("follow_redirects=%v: the deny list lacks %s: %s", follow, r, deny)
			}
		}
	}
	// A deployment that scans its internal network still never reaches what the project excluded.
	cfg, _ := Validate(httpxDescriptor, map[string]any{})
	inv, _ := HttpxInvocation("/b", t.TempDir(), []string{"web.example.com"}, cfg, nil, true, excluded)
	if deny, _ := argOf(inv.Args, "-deny"); deny != strings.Join(excluded, ",") {
		t.Errorf("internal probing allowed: deny list %q, want only the exclusions", deny)
	}
	inv, _ = HttpxInvocation("/b", t.TempDir(), []string{"web.example.com"}, cfg, nil, true, nil)
	if _, ok := argOf(inv.Args, "-deny"); ok {
		t.Errorf("nothing to deny, and a deny list was given: %v", inv.Args)
	}
	// Only addresses and ranges reach the command line.
	if _, err := HttpxInvocation("/b", t.TempDir(), []string{"web.example.com"}, cfg, nil, false, []string{"10.0.0.1 -o /tmp/x"}); err == nil {
		t.Error("an exclusion that is not an address or a range was passed to httpx")
	}
}

func TestNucleiNeverReachesExcludedOrInternalAddresses(t *testing.T) {
	cfg, _ := Validate(nucleiDescriptor, map[string]any{})
	pol := NucleiPolicy{Severities: []string{"high"}}
	excluded := []string{"203.0.113.64/26", "198.51.100.7"}
	inv, err := NucleiInvocation("/bin", t.TempDir(), t.TempDir(), []string{"http://a.example.com"}, cfg, pol, nil, false, excluded)
	if err != nil {
		t.Fatal(err)
	}
	argv := " " + strings.Join(inv.Args, " ") + " "
	if !strings.Contains(argv, " -lna ") {
		t.Errorf("Nuclei may connect to internal addresses: %s", argv)
	}
	if eh, _ := argOf(inv.Args, "-eh"); eh != strings.Join(excluded, ",") {
		t.Errorf("excluded hosts: %q", eh)
	}
	inv, _ = NucleiInvocation("/bin", t.TempDir(), t.TempDir(), []string{"http://a.example.com"}, cfg, pol, nil, true, nil)
	if a := " " + strings.Join(inv.Args, " ") + " "; strings.Contains(a, " -lna ") || strings.Contains(a, " -eh ") {
		t.Errorf("internal probing allowed and nothing excluded: %s", a)
	}
	if _, err := NucleiInvocation("/bin", t.TempDir(), t.TempDir(), []string{"http://a.example.com"}, cfg, pol, nil, false, []string{"a b"}); err == nil {
		t.Error("an exclusion that is not an address or a range was passed to Nuclei")
	}
}
