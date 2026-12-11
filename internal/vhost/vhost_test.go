package vhost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func endpoint(t *testing.T, srv *httptest.Server, tlsOn bool) Endpoint {
	t.Helper()
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(port)
	return Endpoint{IP: host, Port: n, TLS: tlsOn}
}

func hostOf(r *http.Request) string {
	h := r.Host
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	return h
}

// site is a server with a default page that repeats the requested name back (as real default pages
// and redirects do) and two named sites.
func site(w http.ResponseWriter, r *http.Request) {
	switch hostOf(r) {
	case "intranet.corp.test":
		fmt.Fprint(w, "<html><head><title>Staff Intranet</title></head><body>"+strings.Repeat("internal ", 80)+"</body></html>")
	case "old.corp.test":
		http.Error(w, "gone away", http.StatusForbidden)
	default:
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, "<html><head><title>404 %s</title></head><body>No site is configured for %s here.</body></html>", hostOf(r), hostOf(r))
	}
}

func names(hits []Hit) string {
	var out []string
	for _, h := range hits {
		out = append(out, fmt.Sprintf("%s=%d", h.Host, h.Status))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func cands(zone string, guess bool, labels ...string) []Candidate {
	var out []Candidate
	for _, l := range labels {
		out = append(out, Candidate{Host: l + "." + zone, Zone: zone, Guess: guess})
	}
	return out
}

func TestFindsNamedSitesAndIgnoresTheDefaultPage(t *testing.T) {
	for _, tlsOn := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(site))
		if tlsOn {
			srv.StartTLS()
		} else {
			srv.Start()
		}
		res, err := Scan(context.Background(), endpoint(t, srv, tlsOn), cands("corp.test", false, "www", "intranet", "a-much-longer-name-than-the-others", "old", "x"), Options{Timeout: 5 * time.Second})
		srv.Close()
		if err != nil {
			t.Fatalf("tls=%v: %v", tlsOn, err)
		}
		if got := names(res.Hits); got != "intranet.corp.test=200 old.corp.test=403" {
			t.Fatalf("tls=%v: hits %q", tlsOn, got)
		}
		if res.Tested != 5 || res.Errors != 0 || res.Stopped != "" || res.Flooded {
			t.Fatalf("tls=%v: %+v", tlsOn, res)
		}
		for _, h := range res.Hits {
			if h.Host == "intranet.corp.test" && h.Title != "Staff Intranet" {
				t.Fatalf("title %q", h.Title)
			}
		}
	}
}

func TestSendsTheNameAsServerNameOverTLS(t *testing.T) {
	var sni atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && hostOf(r) == "intranet.corp.test" {
			sni.Store(r.TLS.ServerName)
		}
		site(w, r)
	}))
	srv.StartTLS()
	defer srv.Close()
	if _, err := Scan(context.Background(), endpoint(t, srv, true), cands("corp.test", false, "intranet"), Options{}); err != nil {
		t.Fatal(err)
	}
	if sni.Load() != "intranet.corp.test" {
		t.Fatalf("server name %v", sni.Load())
	}
}

func TestRedirectToTheSameNameIsNotASite(t *testing.T) {
	var followed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			followed.Store(true)
		}
		http.Redirect(w, r, "https://"+hostOf(r)+"/welcome", http.StatusMovedPermanently)
	}))
	defer srv.Close()
	res, err := Scan(context.Background(), endpoint(t, srv, false), cands("corp.test", false, "www", "intranet", "api"), Options{})
	if err != nil || len(res.Hits) != 0 || res.Tested != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	if followed.Load() {
		t.Fatal("a redirect was followed")
	}
}

func TestCatchAllForOneDomainIsComparedWithThatDomain(t *testing.T) {
	// Everything under wild.test gets the same shop page; other names get the default page.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch h := hostOf(r); {
		case h == "admin.wild.test":
			fmt.Fprint(w, "<title>Admin</title>")
		case strings.HasSuffix(h, ".wild.test"):
			fmt.Fprint(w, "<title>Shop</title>"+strings.Repeat("x", 500))
		default:
			site(w, r)
		}
	}))
	defer srv.Close()
	list := append(cands("wild.test", false, "www", "api", "admin"), cands("corp.test", false, "www")...)
	res, err := Scan(context.Background(), endpoint(t, srv, false), list, Options{})
	if err != nil || names(res.Hits) != "admin.wild.test=200" {
		t.Fatalf("%q %v", names(res.Hits), err)
	}
}

func TestGuessesAreDroppedWhenTooManyLookLikeSites(t *testing.T) {
	// The server answers made-up names with one page and every other name with a page of its own.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(hostOf(r), "wt-") {
			fmt.Fprint(w, "<title>default</title>")
			return
		}
		fmt.Fprintf(w, "<title>site</title>%s", strings.Repeat("y", 900))
	}))
	defer srv.Close()
	var labels []string
	for i := 0; i < 40; i++ {
		labels = append(labels, fmt.Sprintf("w%d", i))
	}
	list := append(cands("corp.test", false, "known"), cands("corp.test", true, labels...)...)
	res, err := Scan(context.Background(), endpoint(t, srv, false), list, Options{Threads: 8})
	if err != nil || !res.Flooded || names(res.Hits) != "known.corp.test=200" {
		t.Fatalf("flooded=%v hits=%q err=%v", res.Flooded, names(res.Hits), err)
	}
}

func TestUnstableReferenceSkipsTheZone(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1)%2 == 0 {
			w.WriteHeader(http.StatusBadGateway)
		}
		fmt.Fprint(w, "x")
	}))
	defer srv.Close()
	res, err := Scan(context.Background(), endpoint(t, srv, false), cands("corp.test", false, "www"), Options{})
	if err != nil || len(res.Hits) != 0 || len(res.Unstable) != 1 || res.Tested != 0 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestRateLimitedServerProducesNoHits(t *testing.T) {
	// After the reference requests the server answers everything with 429, then with a block page.
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch c := n.Add(1); {
		case c <= 2:
			fmt.Fprint(w, "<title>default</title>")
		case c <= 4:
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "<title>blocked</title>")
		}
	}))
	defer srv.Close()
	var labels []string
	for i := 0; i < 30; i++ {
		labels = append(labels, fmt.Sprintf("n%d", i))
	}
	res, err := Scan(context.Background(), endpoint(t, srv, false), cands("corp.test", false, labels...), Options{Threads: 1})
	if err != nil || len(res.Hits) != 0 || res.Stopped == "" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestUnreachableAddress(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	_, err := Scan(context.Background(), Endpoint{IP: "127.0.0.1", Port: port}, cands("corp.test", false, "www"), Options{Timeout: 2 * time.Second})
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err %v", err)
	}
}

func TestStopsAtTheTimeLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(site))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	opt := Options{Threads: 1, Wait: func(c context.Context) error {
		if calls++; calls > 4 {
			cancel()
		}
		return c.Err()
	}}
	res, err := Scan(ctx, endpoint(t, srv, false), cands("corp.test", false, "a", "b", "c", "d", "e", "f"), opt)
	if err != nil || res.Stopped == "" || res.Tested >= 6 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestNonStandardPortIsPartOfTheHostHeader(t *testing.T) {
	var seen atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "www.") {
			seen.Store(r.Host)
		}
		site(w, r)
	}))
	defer srv.Close()
	ep := endpoint(t, srv, false)
	if _, err := Scan(context.Background(), ep, cands("corp.test", false, "www"), Options{}); err != nil {
		t.Fatal(err)
	}
	if want := "www.corp.test:" + strconv.Itoa(ep.Port); seen.Load() != want {
		t.Fatalf("Host %v, want %s", seen.Load(), want)
	}
}

// A server that closes the connection on every name it does not know (nginx "return 444", a strict
// default server): made-up names get no answer, so a name that does get one is a site.
func TestServerThatDropsUnknownNames(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch hostOf(r) {
		case "test2.corp.test":
			fmt.Fprint(w, "<html><head><title>Public</title></head><body>public site</body></html>")
		case "test4.corp.test":
			fmt.Fprint(w, "<html><head><title>Hidden</title></head><body>hidden admin panel</body></html>")
		default:
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close() // no answer at all
			}
		}
	}))
	defer srv.Close()
	list := append(cands("corp.test", false, "test2"), cands("corp.test", true, "www", "admin", "test4", "dev", "mail")...)
	res, err := Scan(context.Background(), endpoint(t, srv, false), list, Options{Threads: 2, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if got := names(res.Hits); got != "test2.corp.test=200 test4.corp.test=200" || !res.Silent || res.Stopped != "" || res.Flooded {
		t.Fatalf("hits %q, result %+v", got, res)
	}
	for _, h := range res.Hits {
		if h.Host == "test4.corp.test" && (h.Title != "Hidden" || !h.Guess) {
			t.Errorf("hit: %+v", h)
		}
	}

	// A server that drops every name is not serving anything: the address did not answer.
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
	}))
	defer dead.Close()
	if _, err := Scan(context.Background(), endpoint(t, dead, false), list, Options{Threads: 2, Timeout: 3 * time.Second}); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("a server that drops everything: %v", err)
	}

	// A server that drops unknown names and then starts answering made-up ones (a rule changed, a
	// rate limiter stepped in) gives no evidence: nothing is reported.
	var n atomic.Int64
	odd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) <= 2 {
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				conn.Close()
			}
			return
		}
		fmt.Fprint(w, "<html><title>Everything</title>ok</html>")
	}))
	defer odd.Close()
	res, err = Scan(context.Background(), endpoint(t, odd, false), list, Options{Threads: 1, Timeout: 3 * time.Second})
	if err != nil || len(res.Hits) != 0 || res.Stopped == "" {
		t.Fatalf("a server that changes its mind: %+v %v", res, err)
	}
}

// Two tiny pages without a title that differ by a few bytes are still two sites: the default page is
// the same byte for byte for every made-up name, so other content is another page.
func TestSmallPagesThatDifferOnlyInTheirText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOf(r) == "test4.corp.test" {
			fmt.Fprint(w, "hidden admin panel\n")
			return
		}
		fmt.Fprint(w, "public site\n")
	}))
	defer srv.Close()
	list := append(cands("corp.test", false, "test2"), cands("corp.test", true, "www", "admin", "test4", "dev")...)
	res, err := Scan(context.Background(), endpoint(t, srv, false), list, Options{Threads: 2})
	if err != nil || names(res.Hits) != "test4.corp.test=200" || res.Stopped != "" {
		t.Fatalf("hits %q, result %+v, err %v", names(res.Hits), res, err)
	}

	// A default page that changes by itself on every request (a counter, a token) is not compared by
	// content: names that get that page are not sites, and a clearly different page still is.
	var n atomic.Int64
	moving := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOf(r) == "intranet.corp.test" {
			fmt.Fprint(w, "<html><head><title>Staff Intranet</title></head><body>"+strings.Repeat("internal ", 80)+"</body></html>")
			return
		}
		fmt.Fprintf(w, "<html><title>Welcome</title>request %06d</html>", n.Add(1)%1000000)
	}))
	defer moving.Close()
	res, err = Scan(context.Background(), endpoint(t, moving, false), cands("corp.test", true, "www", "admin", "intranet", "dev", "mail"), Options{Threads: 1})
	if err != nil || names(res.Hits) != "intranet.corp.test=200" {
		t.Fatalf("moving default page: hits %q, result %+v, err %v", names(res.Hits), res, err)
	}
}
