package tools

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The Wayback Machine (Internet Archive) keeps an index of every URL it has archived. Asking that
// index for all URLs under a domain gives the hostnames that ever served a page, including ones no
// current data source lists. Only the hostnames are used; the URLs themselves are not stored.
//
//	GET https://web.archive.org/cdx/search/cdx?url=*.<domain>/*&output=txt&fl=original&collapse=urlkey&limit=<n>
//	->  one archived URL per line, for example
//	    http://www.example.com:80/
//	    https://shop.example.com/cart?id=1
//	    http://mail.example.com/robots.txt
//
// The service is slow for large domains and answers 429 or 5xx when busy. An unknown domain gives an
// empty answer with status 200.
var waybackDescriptor = Descriptor{
	ID:             "wayback",
	Name:           "Wayback Machine",
	Module:         ModuleSubdomainEnum,
	Description:    "Passive subdomain discovery from the Internet Archive: every hostname under the domain that the Wayback Machine has ever archived a page for. Finds old and forgotten hosts. Sends nothing to the target itself; the Internet Archive learns which domain is being looked up.",
	Builtin:        true,
	Intrusiveness:  Passive,
	OutputFormat:   "Text (one URL per line)",
	PinnedVersion:  "built-in",
	License:        "Public web service (no software distributed)",
	Homepage:       "https://web.archive.org",
	Targets:        TargetsNames,
	DefaultEnabled: true,
	DisableEffect:  "Hostnames that are only known from archived pages are no longer found.",
	Options: []Option{
		{Key: "max_urls", Label: "Archived URLs to read", Help: "Upper bound on the URLs requested from the index for one domain. More finds more hostnames on large sites and takes longer.", Type: "int", Min: 1000, Max: 500000, Default: 100000},
		{Key: "timeout_seconds", Label: "Request timeout (seconds)", Help: "How long to wait for the whole answer. The index is slow for domains with a long history.", Type: "int", Min: 20, Max: 600, Default: 180},
		{Key: "attempts", Label: "Attempts", Help: "How often the query is tried when the service is busy or answers with an error.", Type: "int", Min: 1, Max: 6, Default: 3},
	},
}

// WaybackBaseURL is where the Wayback Machine's index is reached.
const WaybackBaseURL = "https://web.archive.org"

var waybackBackoff = 20 * time.Second

// WaybackResult is the outcome of one query.
type WaybackResult struct {
	URLs     int // lines read
	Attempts int
}

// WaybackHost returns the hostname of one archived URL, lower-cased and without port or trailing
// dot, or "" when the line holds no usable hostname. The index contains whatever was once crawled,
// including malformed addresses.
func WaybackHost(line string) string {
	s := strings.TrimSpace(line)
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 && i < 10 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || len(s) > 253 || strings.ContainsAny(s, " %*") {
		return ""
	}
	return s
}

// WaybackQuery asks the index for the archived URLs under domain and calls emit once per distinct
// hostname found in them. The names are untrusted: the caller must still check that each one is a
// hostname under the domain. baseURL is WaybackBaseURL outside tests.
func WaybackQuery(ctx context.Context, baseURL, domain string, cfg Config, emit func(host string)) (WaybackResult, error) {
	var out WaybackResult
	if !isSafeHost(domain) {
		return out, errors.New("wayback: the domain is not a canonical hostname")
	}
	base, err := url.Parse(baseURL)
	if err != nil || base.Host == "" {
		return out, errors.New("wayback: invalid service address")
	}
	limit := cfg.Int("max_urls")
	if limit <= 0 {
		limit = 100000
	}
	q := url.Values{"url": {"*." + domain + "/*"}, "output": {"txt"}, "fl": {"original"}, "collapse": {"urlkey"}, "limit": {strconv.Itoa(limit)}}
	target := strings.TrimRight(baseURL, "/") + "/cdx/search/cdx?" + q.Encode()
	timeout := time.Duration(cfg.Int("timeout_seconds")) * time.Second
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	attempts := cfg.Int("attempts")
	if attempts <= 0 {
		attempts = 1
	}
	client := &http.Client{Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 || req.URL.Host != base.Host {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	var last error
	for i := 1; i <= attempts; i++ {
		out.Attempts = i
		seen := map[string]bool{}
		var hosts []string
		n, retry, err := waybackOnce(ctx, client, target, limit, func(h string) {
			if !seen[h] {
				seen[h] = true
				hosts = append(hosts, h)
			}
		})
		if err == nil {
			out.URLs = n
			for _, h := range hosts {
				emit(h)
			}
			return out, nil
		}
		last = err
		if !retry || ctx.Err() != nil || i == attempts {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(i) * waybackBackoff):
		}
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	return out, last
}

func waybackOnce(ctx context.Context, client *http.Client, target string, limit int, emit func(string)) (lines int, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("User-Agent", "watchtower-easm")
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, true, fmt.Errorf("the Wayback Machine did not answer: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return 0, retry, fmt.Errorf("the Wayback Machine answered with HTTP status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); strings.Contains(ct, "html") {
		return 0, true, errors.New("the Wayback Machine answered with a web page instead of the URL list")
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024) // a longer line is not a URL worth reading
	for sc.Scan() {
		lines++
		if h := WaybackHost(sc.Text()); h != "" {
			emit(h)
		}
		if lines > limit+10 {
			break // the service ignored the limit: stop reading
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, bufio.ErrTooLong) {
		return 0, true, errors.New("the Wayback Machine's answer was cut off")
	}
	return lines, false, nil
}
