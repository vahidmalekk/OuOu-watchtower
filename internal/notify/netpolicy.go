package notify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// Policy is the outbound network policy for requests made on behalf of users (notification
// destinations). It is enforced at connect time, after DNS resolution, so a hostname that resolves
// to an internal address — or re-resolves to one later (DNS rebinding) — is refused.
//
// Being placed in a worker with restricted networking is one layer; this policy is the control.
type Policy struct {
	// Allow lists networks that are permitted although they are private (for example a
	// self-hosted Mattermost on an internal address). Empty by default.
	Allow []netip.Prefix
	// AllowHTTP permits plain-HTTP destinations. Off by default.
	AllowHTTP bool
}

// BlockedError reports a destination refused by policy.
type BlockedError struct{ Reason string }

func (e *BlockedError) Error() string { return "destination blocked by network policy: " + e.Reason }

// ParseAllow parses a comma-separated CIDR list.
func ParseAllow(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR", part)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Permitted reports whether a connection to addr is allowed.
func (p *Policy) Permitted(addr netip.Addr) error {
	addr = addr.Unmap().WithZone("")
	for _, a := range p.Allow {
		if a.Contains(addr) {
			return nil
		}
	}
	switch {
	case !addr.IsValid() || addr.IsUnspecified():
		return &BlockedError{"invalid address"}
	case addr.IsLoopback():
		return &BlockedError{"loopback address"}
	case addr.IsPrivate():
		return &BlockedError{"private address (an administrator can allow specific internal networks)"}
	case addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast():
		return &BlockedError{"link-local address (includes cloud metadata services)"}
	case addr.IsMulticast(), addr.IsInterfaceLocalMulticast():
		return &BlockedError{"multicast address"}
	case cgnat.Contains(addr):
		return &BlockedError{"carrier-grade NAT address"}
	case nat64.Contains(addr):
		return &BlockedError{"NAT64 address"}
	}
	return nil
}

// Client returns an HTTP client that enforces the policy on every connection, does not follow
// redirects and does not use proxy settings from the environment.
func (p *Policy) Client(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return &BlockedError{"unparseable address"}
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return &BlockedError{"unparseable address"}
			}
			return p.Permitted(ip)
		},
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		DisableKeepAlives:     true,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: &schemeGuard{next: transport, allowHTTP: p.AllowHTTP},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // a redirect could point anywhere; never follow
		},
	}
}

type schemeGuard struct {
	next      http.RoundTripper
	allowHTTP bool
}

func (g *schemeGuard) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" && !(g.allowHTTP && r.URL.Scheme == "http") {
		return nil, &BlockedError{"only https destinations are allowed"}
	}
	resp, err := g.next.RoundTrip(r)
	if err != nil {
		var blocked *BlockedError
		if errors.As(err, &blocked) {
			return nil, blocked
		}
		var opErr *net.OpError
		if errors.As(err, &opErr) && errors.As(opErr.Err, &blocked) {
			return nil, blocked
		}
	}
	return resp, err
}

var _ = context.Background
