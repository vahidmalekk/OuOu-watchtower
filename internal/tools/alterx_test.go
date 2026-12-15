package tools

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestAlterxInvocation(t *testing.T) {
	d, ok := Lookup("alterx")
	if !ok || d.Intrusiveness != DNS || d.Binary != "alterx" || d.License != "MIT" || !d.DefaultEnabled {
		t.Fatalf("descriptor: %+v", d)
	}
	cfg, errs := Validate(d, map[string]any{})
	if errs != nil {
		t.Fatal(errs)
	}
	dir := t.TempDir()
	inv, err := AlterxInvocation("/usr/local/bin", dir, []string{"api.example.com", "example.com"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Path != "/usr/local/bin/alterx" || strings.Join(inv.Args, " ") != "-l "+dir+"/known.txt -silent -duc -limit 5000 -en" {
		t.Errorf("command: %s %v", inv.Path, inv.Args)
	}
	if raw, _ := os.ReadFile(dir + "/known.txt"); string(raw) != "api.example.com\nexample.com\n" {
		t.Errorf("input file: %q", raw)
	}
	small, _ := Validate(d, map[string]any{"max_candidates": float64(250), "enrich": false})
	if inv, _ = AlterxInvocation("/b", dir, []string{"example.com"}, small); strings.Join(inv.Args, " ") != "-l "+dir+"/known.txt -silent -duc -limit 250" {
		t.Errorf("with settings: %v", inv.Args)
	}
	// Only canonical host names reach the command line or the input file.
	for _, bad := range [][]string{nil, {"example.com", "-oJ"}, {"exa mple.com"}, {"example.com;id"}, {"Example.com"}} {
		if _, err := AlterxInvocation("/b", dir, bad, cfg); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, v := range []map[string]any{{"max_candidates": float64(50)}, {"max_candidates": float64(999999)}, {"max_input": float64(1)}} {
		if _, errs := Validate(d, v); errs == nil {
			t.Errorf("setting %v accepted", v)
		}
	}
	// alterx spells "version" in lower case.
	if m := alterxVersionRe.FindStringSubmatch("[INF] Current version: v0.1.0"); m == nil || m[1] != "0.1.0" {
		t.Errorf("version: %v", m)
	}
}

func TestDnsxExistInvocation(t *testing.T) {
	d, _ := Lookup("dnsx")
	cfg, _ := Validate(d, map[string]any{})
	inv, err := DnsxExistInvocation("/b", t.TempDir(), []string{"a.example.com", "b.example.com"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	args := " " + strings.Join(inv.Args, " ") + " "
	for _, want := range []string{" -a ", " -aaaa ", " -cname ", " -json "} {
		if !strings.Contains(args, want) {
			t.Errorf("missing %s in %s", want, args)
		}
	}
	if strings.Contains(args, " -w ") || strings.Contains(args, " -d ") {
		t.Errorf("this is not a brute-force run: %s", args)
	}
	if in, _ := io.ReadAll(inv.Stdin); string(in) != "a.example.com\nb.example.com\n" {
		t.Errorf("names: %q", in)
	}
	if _, err := DnsxExistInvocation("/b", t.TempDir(), []string{"a.example.com", "x y"}, cfg); err == nil {
		t.Error("a value that is no host name was accepted")
	}
}

func TestAISubdomainsToolIsBuiltInAndOptional(t *testing.T) {
	d, ok := Lookup("ai-subdomains")
	if !ok || !d.Builtin || d.Binary != "" || d.Intrusiveness != DNS || !strings.Contains(d.Description, "Optional") {
		t.Fatalf("descriptor: %+v", d)
	}
	if cfg, errs := Validate(d, map[string]any{}); errs != nil || cfg.Int("max_candidates") != 300 || cfg.Int("max_known") != 200 {
		t.Fatalf("defaults: %v %v", cfg, errs)
	}
}
