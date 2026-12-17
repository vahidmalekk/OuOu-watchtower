package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Subdomain Center (subdomain.center) is a public service that returns the subdomains it knows for a
// domain. It is queried directly, without an external binary, the way the owner's own script does:
//
//	curl -s "https://api.subdomain.center/?domain=<domain>" | jq -r '.[]'
//
// so the answer is taken to be one JSON list of host names: ["a.example.com","b.example.com",…].
//
// NOT observed against the real service when this adapter was written (2026-12-17): the development
// session could not reach it. The format above is what the owner's command implies, and the adapter
// is tested against a stand-in server that answers in that format. Anything else (another JSON
// shape, an HTML page, an error status) is treated as a failed attempt, never as "no subdomains".
// Subfinder has a source of the same name; in a recorded run it returned exactly 500 names for a
// large domain, which suggests a cap there, and is the reason to ask the service directly as well.
var subdomainCenterDescriptor = Descriptor{
	ID:             "subdomaincenter",
	Name:           "Subdomain Center",
	Module:         ModuleSubdomainEnum,
	Description:    "Passive subdomain discovery by asking the public service subdomain.center which subdomains it knows for the domain. Sends nothing to the target itself; subdomain.center learns which domain is being looked up.",
	Builtin:        true,
	Intrusiveness:  Passive,
	OutputFormat:   "JSON",
	PinnedVersion:  "built-in",
	License:        "Public web service (no software distributed)",
	Homepage:       "https://www.subdomain.center",
	Targets:        TargetsNames,
	DefaultEnabled: false,
	DisableEffect:  "Names that only subdomain.center knows are no longer found. Subfinder still asks the same service through its own source, which returns fewer names.",
	Options: []Option{
		{Key: "timeout_seconds", Label: "Request timeout (seconds)", Help: "How long to wait for one answer.", Type: "int", Min: 5, Max: 300, Default: 60},
		{Key: "attempts", Label: "Attempts", Help: "How often the query is tried when the service is overloaded or answers with an error. The pause grows from 10 to 40 seconds between attempts.", Type: "int", Min: 1, Max: 6, Default: 3},
	},
}

// SubdomainCenterBaseURL is where the service is reached.
const SubdomainCenterBaseURL = "https://api.subdomain.center"

// subdomainCenterBackoff is the pause after the first failed attempt; it grows up to four times this.
var subdomainCenterBackoff = 10 * time.Second

// SubdomainCenterMaxBytes bounds one answer.
const SubdomainCenterMaxBytes = 64 << 20

// SubdomainCenterResult is the outcome of one query.
type SubdomainCenterResult struct {
	Names    int // entries in the service's answer
	Attempts int
}

// SubdomainCenterQuery asks the service for the subdomains of domain and calls emit once per distinct
// name (lower-cased, without a wildcard prefix or a trailing dot). The names are untrusted: the
// caller must still check that each one is a hostname under the domain. baseURL is
// SubdomainCenterBaseURL outside tests.
func SubdomainCenterQuery(ctx context.Context, baseURL, domain string, cfg Config, emit func(name string)) (SubdomainCenterResult, error) {
	var out SubdomainCenterResult
	if !isSafeHost(domain) {
		return out, errors.New("subdomain.center: the domain is not a canonical hostname")
	}
	base, err := url.Parse(baseURL)
	if err != nil || base.Host == "" {
		return out, errors.New("subdomain.center: invalid service address")
	}
	target := strings.TrimRight(baseURL, "/") + "/?" + url.Values{"domain": {domain}}.Encode()
	timeout := time.Duration(cfg.Int("timeout_seconds")) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	attempts := cfg.Int("attempts")
	if attempts <= 0 {
		attempts = 1
	}
	client := &http.Client{
		Timeout: timeout,
		// The answer must come from the service itself: never follow a redirect to another host.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL.Host != base.Host {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	var last error
	for i := 1; i <= attempts; i++ {
		out.Attempts = i
		// Names are handed over only from a complete, well-formed answer.
		names, total, retry, err := subdomainCenterOnce(ctx, client, target)
		if err == nil {
			out.Names = total
			for _, s := range names {
				emit(s)
			}
			return out, nil
		}
		last = err
		if !retry || ctx.Err() != nil || i == attempts {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(min(time.Duration(i)*subdomainCenterBackoff, 4*subdomainCenterBackoff)):
		}
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	return out, last
}

func subdomainCenterOnce(ctx context.Context, client *http.Client, target string) (names []string, total int, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, 0, false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "watchtower-easm")
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the URL
		}
		return nil, 0, true, fmt.Errorf("subdomain.center did not answer: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return nil, 0, retry, fmt.Errorf("subdomain.center answered with HTTP status %d", resp.StatusCode)
	}
	limited := &io.LimitedReader{R: resp.Body, N: SubdomainCenterMaxBytes + 1}
	dec := json.NewDecoder(limited)
	tok, err := dec.Token()
	if d, ok := tok.(json.Delim); err != nil || !ok || d != '[' {
		// An HTML page or a JSON object (an error message) is not a list of names.
		return nil, 0, true, errors.New("subdomain.center answered with something other than a JSON list")
	}
	seen := map[string]bool{}
	for dec.More() {
		var raw string
		if err := dec.Decode(&raw); err != nil {
			if limited.N <= 0 {
				return nil, 0, false, fmt.Errorf("subdomain.center answer is larger than %d MiB", SubdomainCenterMaxBytes>>20)
			}
			return nil, 0, false, errors.New("subdomain.center answered with a list that does not hold host names")
		}
		total++
		s := strings.ToLower(strings.TrimSpace(raw))
		s = strings.TrimSuffix(strings.TrimPrefix(s, "*."), ".")
		if s == "" || len(s) > 253 || strings.ContainsAny(s, "@ /") || seen[s] {
			continue
		}
		seen[s] = true
		names = append(names, s)
	}
	if _, err := dec.Token(); err != nil {
		return nil, 0, true, errors.New("subdomain.center answer was cut off")
	}
	return names, total, false, nil
}
