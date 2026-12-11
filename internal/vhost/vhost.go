// Package vhost finds virtual hosts: names a web server answers for although DNS does not point
// them at it. It connects to one address and repeats the same request with different Host headers
// (and, over TLS, server names), then compares each answer with the answer for names that cannot
// exist. A name whose answer is different is a site that server knows.
//
// The package never resolves a name and never follows a redirect: every connection goes to the
// address it was given, whatever the candidate name is. Deciding which addresses may be contacted
// is the caller's job.
package vhost

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Endpoint is one web server address.
type Endpoint struct {
	IP   string
	Port int
	TLS  bool
}

func (e Endpoint) Scheme() string {
	if e.TLS {
		return "https"
	}
	return "http"
}

func (e Endpoint) String() string {
	return e.Scheme() + "://" + net.JoinHostPort(e.IP, strconv.Itoa(e.Port))
}

// Candidate is a name to try on an endpoint.
type Candidate struct {
	Host string // canonical hostname
	// Zone is the domain whose made-up names are the reference for this candidate: a server that
	// answers every name under a domain the same way must not make each of them look like a site.
	Zone string
	// Guess marks a name from a word list, as opposed to one some source has reported.
	Guess bool
}

// Hit is a name the endpoint answers for differently than for a name that does not exist.
type Hit struct {
	Host   string
	Status int
	Title  string
	Bytes  int
	Guess  bool
}

// Options bound one scan.
type Options struct {
	Timeout time.Duration // per request; 8 s when zero
	Threads int           // concurrent requests to the endpoint; 4 when below 1
	// Wait, when set, is called before every request (a rate limiter shared between scans).
	Wait func(context.Context) error
}

// Result is what one endpoint's scan established.
type Result struct {
	Hits     []Hit
	Requests int
	Tested   int      // candidates that received an answer
	Errors   int      // candidates whose request failed
	Unstable []string // zones skipped: the server answers the same made-up name differently each time
	// Flooded: so many guessed names looked like sites that none of them is credible; they were dropped.
	Flooded bool
	// Silent: the server drops requests for names it does not know (it closes the connection without
	// an answer), so any name it does answer for is a site.
	Silent bool
	// Stopped is set when the scan ended early, with the reason. Hits found until then are valid.
	Stopped string
}

// ErrUnreachable means the endpoint did not answer the reference requests at all.
var ErrUnreachable = errors.New("the address did not answer")

const (
	maxBody        = 256 << 10
	userAgent      = "Mozilla/5.0 (compatible; Watchtower-EASM virtual host check)"
	maxErrorsInRow = 15
	maxShifts      = 3
)

type signature struct {
	// sum is a digest of the body with the requested name removed: two answers with the same sum
	// are the same page, whatever their size.
	sum      [sha256.Size]byte
	status   int
	title    string // normalised, for comparison
	shown    string // as the page has it, for display
	location string
	size     int
}

type baseline struct {
	// silent: made-up names get no answer at all; the connection is closed.
	silent   bool
	// sumOK: both reference answers were the same page byte for byte (name removed). Then any other
	// content is a different page, even one of nearly the same size; when the page for made-up names
	// varies by itself (a timestamp, a token), only status, title, redirect and size are compared.
	sum      [sha256.Size]byte
	sumOK    bool
	status   int
	title    string
	titleOK  bool // both reference answers had the same title
	location string
	locOK    bool
	size     int
	tol      int
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// sign reduces an answer to what is compared. Every occurrence of the requested name is removed
// first, so that a page or redirect that merely repeats the name back looks the same for every name.
func sign(status int, location string, body []byte, host string) signature {
	lower := bytes.ToLower(body)
	stripped := bytes.ReplaceAll(lower, []byte(host), nil)
	title, shown := "", ""
	if m := titleRe.FindSubmatch(body); m != nil {
		shown = strings.Join(strings.Fields(strings.ToValidUTF8(string(m[1]), "?")), " ")
		if len(shown) > 200 {
			shown = strings.ToValidUTF8(shown[:200], "")
		}
		title = strings.ReplaceAll(strings.ToLower(shown), host, "{host}")
	}
	location = strings.ReplaceAll(strings.ToLower(location), host, "{host}")
	if len(location) > 300 {
		location = location[:300]
	}
	return signature{status: status, title: title, shown: shown, location: location, size: len(stripped), sum: sha256.Sum256(stripped)}
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func newBaseline(a, b signature) (baseline, bool) {
	if a.status != b.status {
		return baseline{}, false
	}
	size := (a.size + b.size) / 2
	return baseline{status: a.status, title: a.title, titleOK: a.title == b.title, location: a.location, locOK: a.location == b.location,
		size: size, tol: max(32, 3*abs(a.size-b.size), size/50), sum: a.sum, sumOK: a.sum == b.sum}, true
}

func (b baseline) differs(s signature) bool {
	return s.status != b.status || (b.titleOK && s.title != b.title) || (b.locOK && s.location != b.location) || abs(s.size-b.size) > b.tol ||
		(b.sumOK && s.sum != b.sum)
}

// same reports whether two answers for the same name are the same page.
func same(a, b signature) bool {
	return a.status == b.status && a.title == b.title && abs(a.size-b.size) <= max(32, a.size/50)
}

func randomHost(zone string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "wt-" + hex.EncodeToString(b) + "." + zone
}

type scanner struct {
	ep     Endpoint
	opt    Options
	client *http.Client
	mu     sync.Mutex
	reqs   int
}

func newScanner(ep Endpoint, opt Options) *scanner {
	if opt.Timeout <= 0 {
		opt.Timeout = 8 * time.Second
	}
	if opt.Threads < 1 {
		opt.Threads = 4
	}
	addr := net.JoinHostPort(ep.IP, strconv.Itoa(ep.Port))
	dialer := &net.Dialer{Timeout: opt.Timeout}
	tr := &http.Transport{
		Proxy: nil, // never through a proxy from the environment
		// Whatever name the request is for, the connection goes to the endpoint: no name is resolved.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", addr)
		},
		// The certificate is not what is being judged; a hidden site rarely has a matching one.
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // fingerprinting, no data is trusted
		TLSHandshakeTimeout:    opt.Timeout,
		ResponseHeaderTimeout:  opt.Timeout,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &scanner{ep: ep, opt: opt, client: &http.Client{Transport: tr, Timeout: opt.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// fetch requests "/" from the endpoint as host.
func (s *scanner) fetch(ctx context.Context, host string) (signature, error) {
	if s.opt.Wait != nil {
		if err := s.opt.Wait(ctx); err != nil {
			return signature{}, err
		}
	}
	s.mu.Lock()
	s.reqs++
	s.mu.Unlock()
	authority := host
	if (s.ep.TLS && s.ep.Port != 443) || (!s.ep.TLS && s.ep.Port != 80) {
		authority = net.JoinHostPort(host, strconv.Itoa(s.ep.Port))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.ep.Scheme()+"://"+authority+"/", nil)
	if err != nil {
		return signature{}, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,*/*;q=0.8")
	resp, err := s.client.Do(req)
	if err != nil {
		return signature{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return sign(resp.StatusCode, resp.Header.Get("Location"), body, host), nil
}

// reference asks for two names that cannot exist under zone and combines the answers.
func (s *scanner) reference(ctx context.Context, zone string) (baseline, bool, error) {
	a, err := s.fetch(ctx, randomHost(zone))
	if err != nil {
		return baseline{}, false, err
	}
	b, err := s.fetch(ctx, randomHost(zone))
	if err != nil {
		return baseline{}, false, err
	}
	base, ok := newBaseline(a, b)
	return base, ok, nil
}

// dropped reports whether a request failed the way a server refuses a name it does not serve: the
// connection was made and then closed without an answer. A refused connection or a timeout is an
// address that is not answering, which is something else.
func dropped(err error) bool {
	if err == nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, syscall.ECONNREFUSED) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return true
}

// Scan tries every candidate on ep. It returns ErrUnreachable when the endpoint does not answer.
func Scan(ctx context.Context, ep Endpoint, cands []Candidate, opt Options) (Result, error) {
	s := newScanner(ep, opt)
	defer s.client.CloseIdleConnections()
	var res Result
	finish := func() Result {
		s.mu.Lock()
		res.Requests = s.reqs
		s.mu.Unlock()
		return res
	}
	bases := map[string]baseline{}
	unstable := map[string]bool{}
	for _, c := range cands {
		if _, done := bases[c.Zone]; done || unstable[c.Zone] {
			continue
		}
		base, ok, err := s.reference(ctx, c.Zone)
		if err != nil {
			if ctx.Err() != nil {
				res.Stopped = "the time limit was reached"
				return finish(), nil
			}
			if dropped(err) {
				// The server closes the connection on a name it does not know: that is the reference
				// answer for this zone, and a name that gets an answer is a site. Whether the address
				// answers anything at all shows when the candidates are tried.
				bases[c.Zone] = baseline{silent: true}
				res.Silent = true
				continue
			}
			if len(bases) == 0 && len(unstable) == 0 {
				return finish(), fmt.Errorf("%w: %s", ErrUnreachable, cleanErr(err))
			}
			unstable[c.Zone] = true
			res.Unstable = append(res.Unstable, c.Zone)
			continue
		}
		if !ok {
			unstable[c.Zone] = true
			res.Unstable = append(res.Unstable, c.Zone)
			continue
		}
		bases[c.Zone] = base
	}
	if len(bases) == 0 {
		return finish(), nil
	}

	ictx, stop := context.WithCancel(ctx)
	defer stop()
	var (
		mu          sync.Mutex
		errorsInRow int
		shifts      int
		guesses     int
		wg          sync.WaitGroup
	)
	halt := func(reason string) { // callers hold mu
		if res.Stopped == "" {
			res.Stopped = reason
		}
		stop()
	}
	work := make(chan Candidate)
	for i := 0; i < s.opt.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range work {
				base := bases[c.Zone]
				sig, err := s.fetch(ictx, c.Host)
				mu.Lock()
				if err != nil && base.silent && dropped(err) {
					mu.Unlock()
					continue // refused like a made-up name: not a site here
				}
				if err != nil {
					if ictx.Err() == nil {
						res.Errors++
						if errorsInRow++; errorsInRow >= maxErrorsInRow {
							halt("the server stopped answering")
						}
					}
					mu.Unlock()
					continue
				}
				errorsInRow = 0
				res.Tested++
				if c.Guess {
					guesses++
				}
				mu.Unlock()
				// 421 (wrong server for this name) and 429 (slow down) say nothing about a site.
				if sig.status == http.StatusMisdirectedRequest || sig.status == http.StatusTooManyRequests || (!base.silent && !base.differs(sig)) {
					continue
				}
				// Ask again, and ask for a fresh made-up name: the difference only counts if the name
				// still gets its own answer while made-up names still get the reference answer.
				again, err := s.fetch(ictx, c.Host)
				if err != nil || !same(sig, again) {
					continue
				}
				fresh, err := s.fetch(ictx, randomHost(c.Zone))
				if err != nil && !(base.silent && dropped(err)) {
					continue
				}
				mu.Lock()
				// The reference must still hold: a made-up name is still dropped, or still gets the same page.
				if (base.silent && err == nil) || (!base.silent && base.differs(fresh)) {
					if shifts++; shifts >= maxShifts {
						halt("the server changed how it answers during the check (probably a rate limit)")
					}
					mu.Unlock()
					continue
				}
				res.Hits = append(res.Hits, Hit{Host: c.Host, Status: sig.status, Title: again.shown, Bytes: sig.size, Guess: c.Guess})
				mu.Unlock()
			}
		}()
	}
feed:
	for _, c := range cands {
		if _, ok := bases[c.Zone]; !ok {
			continue
		}
		select {
		case work <- c:
		case <-ictx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
	if res.Stopped == "" && ctx.Err() != nil {
		res.Stopped = "the time limit was reached"
	}
	// Nothing answered under any name, and made-up names were dropped too: the address is not serving.
	if res.Silent && res.Tested == 0 && res.Stopped == "" {
		silentOnly := true
		for _, b := range bases {
			if !b.silent {
				silentOnly = false
			}
		}
		if silentOnly {
			return finish(), fmt.Errorf("%w: it closes every connection without an answer", ErrUnreachable)
		}
	}
	// A server on which a large share of guessed names "exist" is answering by some rule, not hosting
	// that many sites: none of the guesses is evidence then. Names a source reported are kept.
	guessHits := 0
	for _, h := range res.Hits {
		if h.Guess {
			guessHits++
		}
	}
	if guessHits > max(15, guesses/10) {
		kept := res.Hits[:0]
		for _, h := range res.Hits {
			if !h.Guess {
				kept = append(kept, h)
			}
		}
		res.Hits, res.Flooded = kept, true
	}
	return finish(), nil
}

func cleanErr(err error) string {
	msg := err.Error()
	if i := strings.LastIndex(msg, ": "); i >= 0 && i+2 < len(msg) {
		msg = msg[i+2:]
	}
	if len(msg) > 120 {
		msg = msg[:120]
	}
	return msg
}
