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

// crt.sh is a public search service over Certificate Transparency logs (operated by Sectigo). It is
// queried directly, without an external binary:
//
//	GET https://crt.sh/?q=%25.<domain>&output=json
//	->  [{"issuer_ca_id":…,"common_name":"a.example.com","name_value":"a.example.com\n*.example.com",…},…]
//
// Observed behaviour this adapter is written against: name_value holds one or more names separated
// by newlines; names may be wildcards ("*.example.com") or e-mail addresses; large domains return
// tens of megabytes; under load the service answers 429, 502, 503 or 504, or an HTML error page with
// status 200, and a repeat a few seconds later usually succeeds.
var crtshDescriptor = Descriptor{
	ID:             "crtsh",
	Name:           "crt.sh",
	Module:         ModuleSubdomainEnum,
	Description:    "Passive subdomain discovery from Certificate Transparency logs, by asking crt.sh for every certificate issued under the domain. Sends nothing to the target itself; crt.sh learns which domain is being looked up.",
	Builtin:        true,
	Intrusiveness:  Passive,
	OutputFormat:   "JSON",
	PinnedVersion:  "built-in",
	License:        "Public web service (no software distributed)",
	Homepage:       "https://crt.sh",
	Targets:        TargetsNames,
	DefaultEnabled: true,
	DisableEffect:  "Certificate names are then only collected through Subfinder's own crt.sh source, which gives up sooner when the service is slow.",
	Options: []Option{
		{Key: "timeout_seconds", Label: "Request timeout (seconds)", Help: "How long to wait for one answer. crt.sh is slow for domains with many certificates.", Type: "int", Min: 10, Max: 300, Default: 90},
		{Key: "attempts", Label: "Attempts", Help: "How often the query is tried when crt.sh is overloaded or answers with an error. The pause grows from 15 seconds to a minute between attempts.", Type: "int", Min: 1, Max: 10, Default: 6},
		{Key: "exclude_expired", Label: "Skip expired certificates", Help: "Only names on certificates that are still valid. Fewer old names, but names that only ever appeared on expired certificates are missed.", Type: "bool", Default: false},
	},
}

// CrtshBaseURL is where crt.sh is reached.
const CrtshBaseURL = "https://crt.sh"

// crtshBackoff is the pause after the first failed attempt; it grows linearly up to four times this.
// An overloaded crt.sh (observed 2026-12-08: four 502 answers within a minute) needs that long.
var crtshBackoff = 15 * time.Second

// CrtshMaxBytes bounds one answer.
const CrtshMaxBytes = 128 << 20

// CrtshResult is the outcome of one query.
type CrtshResult struct {
	Certificates int
	Attempts     int
}

// CrtshQuery asks crt.sh for every name on certificates under domain and calls emit once per name
// (lower-cased, without a wildcard prefix; e-mail addresses and empty names left out). The names are untrusted: the caller must still check that
// each one is a hostname under the domain. baseURL is CrtshBaseURL outside tests.
func CrtshQuery(ctx context.Context, baseURL, domain string, cfg Config, emit func(name string)) (CrtshResult, error) {
	var out CrtshResult
	if !isSafeHost(domain) {
		return out, errors.New("crt.sh: the domain is not a canonical hostname")
	}
	q := url.Values{"q": {"%." + domain}, "output": {"json"}}
	if cfg.Bool("exclude_expired") {
		q.Set("exclude", "expired")
	}
	target := strings.TrimRight(baseURL, "/") + "/?" + q.Encode()
	base, err := url.Parse(baseURL)
	if err != nil || base.Host == "" {
		return out, errors.New("crt.sh: invalid service address")
	}
	timeout := time.Duration(cfg.Int("timeout_seconds")) * time.Second
	if timeout <= 0 {
		timeout = 90 * time.Second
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
		// Names are collected first and handed over only from a complete, well-formed answer. The
		// same name is on many certificates, so they are de-duplicated while the answer is read.
		var names []string
		seen := map[string]bool{}
		n, retry, err := crtshOnce(ctx, client, target, func(s string) {
			if !seen[s] {
				seen[s] = true
				names = append(names, s)
			}
		})
		if err == nil {
			out.Certificates = n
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
		case <-time.After(min(time.Duration(i)*crtshBackoff, 4*crtshBackoff)):
		}
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	return out, last
}

func crtshOnce(ctx context.Context, client *http.Client, target string, emit func(string)) (certs int, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "watchtower-easm")
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the URL
		}
		return 0, true, fmt.Errorf("crt.sh did not answer: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return 0, retry, fmt.Errorf("crt.sh answered with HTTP status %d", resp.StatusCode)
	}
	limited := &io.LimitedReader{R: resp.Body, N: CrtshMaxBytes + 1}
	dec := json.NewDecoder(limited)
	tok, err := dec.Token()
	if d, ok := tok.(json.Delim); err != nil || !ok || d != '[' {
		// An HTML error page with status 200 is what an overloaded crt.sh sends.
		return 0, true, errors.New("crt.sh answered with something other than a JSON list")
	}
	for dec.More() {
		var row struct {
			NameValue  string `json:"name_value"`
			CommonName string `json:"common_name"`
		}
		if err := dec.Decode(&row); err != nil {
			if limited.N <= 0 {
				return 0, false, fmt.Errorf("crt.sh answer is larger than %d MiB", CrtshMaxBytes>>20)
			}
			return 0, true, errors.New("crt.sh answer was cut off or malformed")
		}
		certs++
		for _, raw := range append(strings.Split(row.NameValue, "\n"), row.CommonName) {
			s := strings.ToLower(strings.TrimSpace(raw))
			s = strings.TrimSuffix(strings.TrimPrefix(s, "*."), ".")
			if s == "" || len(s) > 253 || strings.ContainsAny(s, "@ /") {
				continue
			}
			emit(s)
		}
	}
	if _, err := dec.Token(); err != nil {
		return 0, true, errors.New("crt.sh answer was cut off")
	}
	return certs, false, nil
}
