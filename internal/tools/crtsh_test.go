package tools

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func crtshNames(t *testing.T, url, domain string, cfg Config) ([]string, CrtshResult, error) {
	t.Helper()
	var names []string
	res, err := CrtshQuery(context.Background(), url, domain, cfg, func(n string) { names = append(names, n) })
	sort.Strings(names)
	return names, res, err
}

func TestCrtshQuery(t *testing.T) {
	defer func(d time.Duration) { crtshBackoff = d }(crtshBackoff)
	crtshBackoff = 10 * time.Millisecond
	cfg, errs := Validate(crtshDescriptor, map[string]any{"attempts": 2, "timeout_seconds": 10})
	if errs != nil {
		t.Fatal(errs)
	}
	var calls atomic.Int32
	var query atomic.Value
	mode := "ok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		query.Store(r.URL.Query().Get("q") + "|" + r.URL.Query().Get("output") + "|" + r.URL.Query().Get("exclude"))
		switch {
		case mode == "busy-once" && n == 1:
			http.Error(w, "busy", http.StatusBadGateway)
		case mode == "html":
			_, _ = w.Write([]byte("<html><body>Sorry, something went wrong</body></html>"))
		case mode == "cut":
			_, _ = w.Write([]byte(`[{"name_value":"a.acme.test"},{"name_val`))
		case mode == "notfound":
			http.Error(w, "no", http.StatusNotFound)
		case mode == "redirect":
			http.Redirect(w, r, "http://198.51.100.1/elsewhere", http.StatusFound)
		default:
			// The shape crt.sh answers with: several names per entry, wildcards, an e-mail address,
			// upper case, a trailing dot, a name of another domain.
			_, _ = w.Write([]byte(`[
 {"issuer_ca_id":1,"common_name":"acme.test","name_value":"acme.test\n*.acme.test\nWWW.acme.test"},
 {"issuer_ca_id":1,"common_name":"api.acme.test","name_value":"api.acme.test.\nadmin@acme.test"},
 {"issuer_ca_id":2,"common_name":"*.dev.acme.test","name_value":"*.dev.acme.test\nwww.acme.test\nshop.other.test"},
 {"issuer_ca_id":2,"common_name":"","name_value":""}
]`))
		}
	}))
	defer srv.Close()

	names, res, err := crtshNames(t, srv.URL, "acme.test", cfg)
	if err != nil || res.Certificates != 4 || res.Attempts != 1 {
		t.Fatalf("query: %v %+v", err, res)
	}
	if got := strings.Join(names, ","); got != "acme.test,api.acme.test,dev.acme.test,shop.other.test,www.acme.test" {
		t.Errorf("names: %s", got) // the caller, not the adapter, drops names outside the domain
	}
	if q := query.Load().(string); q != "%.acme.test|json|" {
		t.Errorf("query sent: %q", q)
	}
	cfgX, _ := Validate(crtshDescriptor, map[string]any{"exclude_expired": true})
	if _, _, err := crtshNames(t, srv.URL, "acme.test", cfgX); err != nil || !strings.HasSuffix(query.Load().(string), "|expired") {
		t.Errorf("exclude_expired: %v %q", err, query.Load())
	}

	// An overloaded service is asked again.
	mode = "busy-once"
	calls.Store(0)
	fast, _ := Validate(crtshDescriptor, map[string]any{"attempts": 2})
	if names, res, err := crtshNames(t, srv.URL, "acme.test", fast); err != nil || res.Attempts != 2 || len(names) != 5 {
		t.Errorf("retry: %v %+v %v", err, res, names)
	}

	one, _ := Validate(crtshDescriptor, map[string]any{"attempts": 1})
	for m, want := range map[string]string{"html": "other than a JSON list", "cut": "cut off or malformed", "notfound": "HTTP status 404", "redirect": "HTTP status 302"} {
		mode = m
		names, _, err := crtshNames(t, srv.URL, "acme.test", one)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", m, err, want)
		}
		if len(names) != 0 {
			t.Errorf("%s: an incomplete or foreign answer must not yield names: %v", m, names)
		}
	}
	// A client error is final: not asked again.
	mode = "notfound"
	calls.Store(0)
	if _, res, _ := crtshNames(t, srv.URL, "acme.test", cfg); res.Attempts != 1 || calls.Load() != 1 {
		t.Errorf("404 must not be retried: %+v calls=%d", res, calls.Load())
	}
	// Only a canonical hostname is ever put into the query.
	for _, bad := range []string{"", "acme.test/../x", "acme.test&output=html", "Acme.test", "-acme.test"} {
		calls.Store(0)
		if _, _, err := crtshNames(t, srv.URL, bad, cfg); err == nil || calls.Load() != 0 {
			t.Errorf("domain %q must be refused before any request", bad)
		}
	}
	if d, ok := Lookup("crtsh"); !ok || !d.Builtin || d.Intrusiveness != Passive {
		t.Errorf("descriptor: %+v", d)
	}
	if inst := Detect(context.Background(), crtshDescriptor, "/nonexistent"); !inst.Installed || inst.Version != "built-in" {
		t.Errorf("a built-in tool needs no binary: %+v", inst)
	}
}
