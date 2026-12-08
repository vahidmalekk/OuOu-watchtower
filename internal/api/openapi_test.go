package api_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/watchtower-easm/watchtower/internal/api"
)

// The OpenAPI document is hand-maintained for now, so this test stops it drifting from the router:
// every served route must be documented and every documented operation must be served.
func TestOpenAPIDocumentMatchesRouter(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	pathRe := regexp.MustCompile(`^  (/[^:]*):\s*$`)
	opRe := regexp.MustCompile(`^    (get|post|put|patch|delete):\s*$`)
	var current string
	for _, line := range strings.Split(string(raw), "\n") {
		if m := pathRe.FindStringSubmatch(line); m != nil {
			current = m[1]
		} else if m := opRe.FindStringSubmatch(line); m != nil && current != "" {
			documented[strings.ToUpper(m[1])+" /api/v1"+current] = true
		} else if line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "paths:") {
			current = ""
		}
	}
	served := map[string]bool{}
	for _, r := range api.Routes() {
		served[r] = true
		if !documented[r] {
			t.Errorf("route %q is not in api/openapi.yaml", r)
		}
	}
	for d := range documented {
		if !served[d] {
			t.Errorf("api/openapi.yaml documents %q, which the server does not serve", d)
		}
	}
	if len(documented) == 0 {
		t.Fatal("no operations parsed from the OpenAPI document")
	}
}
