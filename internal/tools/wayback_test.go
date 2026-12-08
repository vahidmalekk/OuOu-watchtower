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

func TestWaybackHost(t *testing.T) {
	for line, want := range map[string]string{
		"http://www.example.com:80/":                    "www.example.com",
		"https://Shop.Example.com/cart?id=1#top":        "shop.example.com",
		"http://mail.example.com.":                      "mail.example.com",
		"example.com/robots.txt":                        "example.com",
		"http://user:secret@intra.example.com:8080/x":   "intra.example.com",
		"https://a.example.com?x=http://b.example.com/": "a.example.com",
		"ftp://files.example.com/pub":                   "files.example.com",
		"":                                              "",
		"http:///nothing":                               "",
		"http://%20x.example.com/":                      "",
		"http://*.example.com/":                         "",
		"http://two words.example.com/":                 "",
	} {
		if got := WaybackHost(line); got != want {
			t.Errorf("%q: got %q, want %q", line, got, want)
		}
	}
}

func TestWaybackQuery(t *testing.T) {
	defer func(d time.Duration) { waybackBackoff = d }(waybackBackoff)
	waybackBackoff = 10 * time.Millisecond
	var calls atomic.Int32
	mode := "ok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		switch {
		case mode == "busy-once" && n == 1:
			http.Error(w, "busy", http.StatusTooManyRequests)
		case mode == "html":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>Wayback Machine is under maintenance</html>"))
		case mode == "notfound":
			http.Error(w, "no", http.StatusNotFound)
		case mode == "empty":
		default:
			_, _ = w.Write([]byte("http://www.acme.test/\nhttps://www.acme.test/a\nhttp://old.acme.test:8080/x\nhttp://cdn.other.test/y\n"))
		}
	}))
	defer srv.Close()
	cfg, _ := Validate(waybackDescriptor, map[string]any{"attempts": 2, "timeout_seconds": 20})
	run := func(domain string) ([]string, WaybackResult, error) {
		var hosts []string
		res, err := WaybackQuery(context.Background(), srv.URL, domain, cfg, func(h string) { hosts = append(hosts, h) })
		sort.Strings(hosts)
		return hosts, res, err
	}
	hosts, res, err := run("acme.test")
	if err != nil || res.URLs != 4 || strings.Join(hosts, ",") != "cdn.other.test,old.acme.test,www.acme.test" {
		t.Errorf("query: %v %+v %v", err, res, hosts) // the caller drops names outside the domain
	}
	mode = "busy-once"
	calls.Store(0)
	if hosts, res, err := run("acme.test"); err != nil || res.Attempts != 2 || len(hosts) != 3 {
		t.Errorf("retry: %v %+v %v", err, res, hosts)
	}
	mode = "empty"
	if hosts, res, err := run("acme.test"); err != nil || res.URLs != 0 || len(hosts) != 0 {
		t.Errorf("a domain the archive does not know: %v %+v %v", err, res, hosts)
	}
	mode = "html"
	if hosts, _, err := run("acme.test"); err == nil || len(hosts) != 0 {
		t.Errorf("a maintenance page must not be read as a URL list: %v %v", err, hosts)
	}
	mode = "notfound"
	calls.Store(0)
	if _, res, err := run("acme.test"); err == nil || res.Attempts != 1 || calls.Load() != 1 {
		t.Errorf("a client error is final: %v %+v", err, res)
	}
	for _, bad := range []string{"", "acme.test/*&output=json", "Acme.test", "-x"} {
		calls.Store(0)
		if _, _, err := run(bad); err == nil || calls.Load() != 0 {
			t.Errorf("domain %q must be refused before any request", bad)
		}
	}
	if d, ok := Lookup("wayback"); !ok || !d.Builtin || d.Intrusiveness != Passive {
		t.Errorf("descriptor: %+v", d)
	}
}
