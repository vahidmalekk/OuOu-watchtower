package tools

import (
	"testing"

	"golang.org/x/net/publicsuffix"
)

func TestTLDBruteForceDescriptorAndEndings(t *testing.T) {
	d, ok := Lookup("tld-bruteforce")
	if !ok || d.Intrusiveness != DNS || d.Binary != "dnsx" || d.SharesConfigWith != "dnsx" || d.Targets != TargetsNames {
		t.Fatalf("descriptor: %+v", d)
	}
	// It widens what a project scans, so it never runs unless a project ticks it.
	if d.DefaultEnabled {
		t.Fatal("the TLD brute force must be off by default")
	}
	def, errs := Validate(d, map[string]any{})
	if errs != nil {
		t.Fatalf("defaults: %v", errs)
	}
	if def.Int("max_new") != 25 || !def.Bool("all_endings") || !def.Bool("same_owner_only") {
		t.Errorf("defaults: %+v", def)
	}
	all := TLDEndings(def)
	if len(all) < 2000 {
		t.Errorf("%d endings with the whole list, want more than 2000", len(all))
	}
	seen := map[string]bool{}
	registrable := 0
	for _, e := range all {
		if seen[e] {
			t.Errorf("ending %q is listed twice", e)
		}
		seen[e] = true
		if !labelRe.MatchString(e) {
			t.Errorf("ending %q is not a plain DNS name", e)
		}
		if got, err := publicsuffix.EffectiveTLDPlusOne("zzqq." + e); err == nil && got == "zzqq."+e {
			registrable++
		}
	}
	for _, want := range []string{"com", "co", "ir", "io", "co.uk", "co.ir", "com.tr", "com.au"} {
		if !seen[want] {
			t.Errorf("ending %q is missing", want)
		}
	}
	// The list was made from an older copy of the public suffix list than the one compiled in; a
	// few endings may have changed status since, and the scan skips those.
	if registrable < len(all)*97/100 {
		t.Errorf("a name is a registrable domain under only %d of %d endings", registrable, len(all))
	}

	few, _ := Validate(d, map[string]any{"all_endings": false})
	if n := len(TLDEndings(few)); n < 50 || n > 250 {
		t.Errorf("%d common endings, want about a hundred", n)
	}
	// The operator's own endings: a leading dot and capitals are accepted, anything else is refused.
	own, errs := Validate(d, map[string]any{"all_endings": false, "custom_endings": []any{".Example", "corp.example"}})
	if errs != nil {
		t.Fatalf("own endings: %v", errs)
	}
	got := map[string]bool{}
	for _, e := range TLDEndings(own) {
		got[e] = true
	}
	if !got["example"] || !got["corp.example"] {
		t.Errorf("own endings not used: %v", own.List("custom_endings"))
	}
	for _, bad := range []string{"-r 1.1.1.1", "co uk", "a/b", "$(id)"} {
		if _, errs := Validate(d, map[string]any{"custom_endings": []any{bad}}); errs == nil {
			t.Errorf("ending %q was accepted", bad)
		}
	}
	if _, errs := Validate(d, map[string]any{"max_new": 0}); errs == nil {
		t.Error("max_new 0 was accepted")
	}
}
