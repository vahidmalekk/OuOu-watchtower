package discovery_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/testdb"
)

// An address range in a project's exclusions must not be touched, also when an in-scope hostname
// resolves into it. The exclusion used to apply to address targets only: the port scan was given
// the excluded address, and the HTTP probe reached it by name.
func TestAHostnameThatResolvesToAnExcludedAddressIsNotProbed(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := h.project("Excl", 2, 3, []string{"corp.test"}, nil, nil)
	if err := h.q.InsertExclusion(ctx, db.InsertExclusionParams{ID: uuid.Must(uuid.NewV7()), ProjectID: p.ID, Kind: "cidr", Value: "203.0.113.64/26"}); err != nil {
		t.Fatal(err)
	}
	if err := h.q.InsertExclusion(ctx, db.InsertExclusionParams{ID: uuid.Must(uuid.NewV7()), ProjectID: p.ID, Kind: "ip", Value: "203.0.113.200"}); err != nil {
		t.Fatal(err)
	}
	testdb.Put(t, h.bin, "subfinder.jsonl", `{"host":"web.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n"+
		`{"host":"legacy.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n"+`{"host":"fragile.corp.test","input":"corp.test","sources":["crtsh"]}`+"\n")
	testdb.Put(t, h.bin, "records.jsonl", rec("corp.test", "a", "203.0.113.5")+rec("web.corp.test", "a", "203.0.113.10")+
		rec("legacy.corp.test", "a", "203.0.113.70")+rec("fragile.corp.test", "a", "203.0.113.10,203.0.113.200"))
	testdb.Put(t, h.bin, "naabu.jsonl", `{"host":"web.corp.test","ip":"203.0.113.10","port":80,"protocol":"tcp"}`+"\n"+
		`{"host":"legacy.corp.test","ip":"203.0.113.70","port":22,"protocol":"tcp"}`+"\n")
	testdb.Put(t, h.bin, "httpx.jsonl", `{"input":"web.corp.test","url":"http://web.corp.test","status_code":200,"title":"Web","failed":false}`+"\n"+
		`{"input":"legacy.corp.test","url":"http://legacy.corp.test","status_code":200,"title":"Legacy","failed":false}`+"\n")
	s := h.scan(p.ID)
	if s.State != "COMPLETED" {
		t.Fatalf("scan: %s %s", s.State, s.Stats)
	}
	read := func(name string) []string {
		b, _ := os.ReadFile(filepath.Join(h.bin, name))
		return strings.Fields(string(b))
	}
	for _, addr := range read("naabu.targets") {
		if addr == "203.0.113.70" || addr == "203.0.113.200" {
			t.Errorf("the port scan was given the excluded address %s", addr)
		}
	}
	for _, name := range read("httpx.targets") {
		if strings.HasPrefix(name, "legacy.corp.test") || strings.HasPrefix(name, "fragile.corp.test") {
			t.Errorf("the HTTP probe was given %s, which resolves to an excluded address", name)
		}
	}
	if !contains(read("naabu.targets"), "203.0.113.10") || !contains(read("httpx.targets"), "web.corp.test") {
		t.Errorf("the host outside the exclusions was not probed: %v %v", read("naabu.targets"), read("httpx.targets"))
	}
	for _, name := range []string{"legacy.corp.test", "fragile.corp.test"} {
		pr := h.profile(p.ID, name)
		if len(pr.Ports) != 0 || pr.HttpCheckedAt != nil || !strings.Contains(pr.PortsSkipped, "exclusions") {
			t.Errorf("%s: ports %v, http checked %v, reason %q", name, pr.Ports, pr.HttpCheckedAt, pr.PortsSkipped)
		}
	}
	// The names stay in the inventory, resolved and in scope: only probing is withheld.
	if a := h.assets(p.ID, "subdomain")["legacy.corp.test"]; a.ScopeStatus != "in_scope" || a.Verification != "verified" {
		t.Errorf("legacy.corp.test: %+v", a)
	}
}
