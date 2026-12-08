package tools

import (
	"strings"
	"testing"
)

func TestAmassAdapter(t *testing.T) {
	cases := []struct {
		line string
		want string
		ok   bool
	}{
		// Captured from Amass v4.2.0.
		{"vulnweb.com (FQDN) --> mx_record --> alt3.aspmx.l.google.com (FQDN)", "vulnweb.com,alt3.aspmx.l.google.com", true},
		{"testphp.vulnweb.com (FQDN) --> a_record --> 44.228.249.3 (IPAddress)", "testphp.vulnweb.com", true},
		{"alt2.aspmx.l.google.com (FQDN) --> aaaa_record --> 2607:f8b0:4023:3c03::1a (IPAddress)", "alt2.aspmx.l.google.com", true},
		{"44.224.0.0/11 (Netblock) --> contains --> 44.228.249.3 (IPAddress)", "", true},
		{"16509 (ASN) --> managed_by --> AMAZON-02 - Amazon.com, Inc. (RIROrganization)", "", true},
		{"0 (ASN) --> managed_by --> Reserved Network Address Blocks (RIROrganization)", "", true},
		{"WWW.Example.COM. (FQDN) --> cname_record --> edge.cdn.test (FQDN)", "www.example.com,edge.cdn.test", true},
		{"", "", false},
		{"The enumeration has finished", "", false},
		{"Discoveries are being migrated into the local database", "", false},
		{"a.example.com", "", false},
	}
	for _, c := range cases {
		names, ok := ParseAmassLine([]byte(c.line))
		if ok != c.ok || strings.Join(names, ",") != c.want {
			t.Errorf("%q: got %v %v, want %q %v", c.line, names, ok, c.want, c.ok)
		}
	}
	cfg, errs := Validate(amassDescriptor, map[string]any{"max_minutes": 7, "dns_qps": 150})
	if errs != nil {
		t.Fatal(errs)
	}
	inv, err := AmassInvocation("/bin", "/tmp/run", "example.com", cfg)
	if err != nil || inv.Path != "/bin/amass" || strings.Join(inv.Args, " ") != "enum -passive -d example.com -nocolor -timeout 7 -dir /tmp/run/amass -dns-qps 150" {
		t.Errorf("invocation: %v %+v", err, inv)
	}
	def, _ := Validate(amassDescriptor, map[string]any{})
	if inv, _ := AmassInvocation("/bin", "/tmp/run", "example.com", def); strings.Contains(strings.Join(inv.Args, " "), "dns-qps") || !strings.Contains(strings.Join(inv.Args, " "), "-timeout 10") {
		t.Errorf("defaults: %v", inv.Args)
	}
	for _, bad := range []string{"", "-d", "example.com -active", "example.com,other.test", "Example.com"} {
		if _, err := AmassInvocation("/bin", "/tmp/run", bad, cfg); err == nil {
			t.Errorf("domain %q must be refused", bad)
		}
	}
	if _, errs := Validate(amassDescriptor, map[string]any{"max_minutes": 600}); errs == nil {
		t.Error("an out-of-range time limit must be rejected")
	}
	if d, _ := Lookup("amass"); d.Intrusiveness != DNS {
		t.Error("Amass resolves names, so it is not a passive tool")
	}
}
