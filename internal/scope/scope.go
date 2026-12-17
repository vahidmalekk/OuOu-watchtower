// Package scope canonicalises targets and decides what is in scope. It is the single place where
// "may Watchtower touch this?" is answered; discovery code never makes that decision itself.
package scope

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	TypeRootDomain = "root_domain"
	TypeSubdomain  = "subdomain"
	TypeIP         = "ip_address"
	TypeCIDR       = "cidr"

	InScope    = "in_scope"
	OutOfScope = "out_of_scope"
	Excluded   = "excluded"

	// MinIPv4Prefix / MinIPv6Prefix bound how large an authorized range may be.
	MinIPv4Prefix = 16
	MinIPv6Prefix = 48
)

var labelRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// CanonicalHost returns the canonical form of a hostname: lower case, no trailing dot,
// IDNA-encoded ASCII. It rejects anything that is not a plain multi-label hostname.
func CanonicalHost(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return "", errors.New("empty hostname")
	}
	if len(h) > 253 {
		return "", errors.New("hostname is longer than 253 characters")
	}
	if strings.ContainsAny(h, " \t\r\n/\\@:?#*") {
		return "", errors.New("not a hostname (enter a bare name such as example.com)")
	}
	// Plain ASCII names are checked by the label grammar below (which, unlike IDNA's strict rules,
	// allows the underscore labels DNS really uses, such as _dmarc). Only non-ASCII names go
	// through IDNA.
	if !isASCII(h) {
		ascii, err := idna.Lookup.ToASCII(h)
		if err != nil {
			return "", errors.New("not a valid internationalised hostname")
		}
		h = ascii
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", errors.New("is an IP address, not a hostname")
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return "", errors.New("hostname needs at least two labels (for example example.com)")
	}
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return "", fmt.Errorf("label %q is not valid in a hostname", l)
		}
	}
	return h, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// RootDomain returns the registrable domain (public suffix + one label) of a canonical hostname.
func RootDomain(host string) string {
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

// Target is one authorized seed.
type Target struct {
	Type              string
	Value             string
	IncludeSubdomains bool
}

// ParseTarget detects the type of a user-supplied target and canonicalises it.
func ParseTarget(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, errors.New("empty")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return Target{}, errors.New("not a valid CIDR range")
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
		if err := checkAddr(p.Addr()); err != nil {
			return Target{}, err
		}
		if p.IsSingleIP() {
			return Target{Type: TypeIP, Value: p.Addr().String()}, nil
		}
		if p.Addr().Is4() && p.Bits() < MinIPv4Prefix {
			return Target{}, fmt.Errorf("range is too large: the largest IPv4 range accepted is /%d", MinIPv4Prefix)
		}
		if p.Addr().Is6() && p.Bits() < MinIPv6Prefix {
			return Target{}, fmt.Errorf("range is too large: the largest IPv6 range accepted is /%d", MinIPv6Prefix)
		}
		return Target{Type: TypeCIDR, Value: p.String()}, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap().WithZone("")
		if err := checkAddr(a); err != nil {
			return Target{}, err
		}
		return Target{Type: TypeIP, Value: a.String()}, nil
	}
	h, err := CanonicalHost(s)
	if err != nil {
		return Target{}, err
	}
	if suffix, icann := publicsuffix.PublicSuffix(h); suffix == h && icann {
		return Target{}, errors.New("is a public suffix (shared by many organisations), not a domain you can own")
	}
	if RootDomain(h) == h {
		return Target{Type: TypeRootDomain, Value: h, IncludeSubdomains: true}, nil
	}
	return Target{Type: TypeSubdomain, Value: h, IncludeSubdomains: true}, nil
}

func checkAddr(a netip.Addr) error {
	switch {
	case !a.IsValid() || a.IsUnspecified():
		return errors.New("not a usable address")
	case a.IsLoopback():
		return errors.New("loopback addresses cannot be targets")
	case a.IsMulticast(), a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(), a.IsInterfaceLocalMulticast():
		return errors.New("multicast and link-local addresses cannot be targets")
	case a.IsPrivate():
		return errors.New("private (internal) addresses are not accepted as external targets")
	}
	return nil
}

// Exclusion removes something from scope. Exclusions always win over targets.
type Exclusion struct {
	Kind  string // domain | ip | cidr | pattern
	Value string
}

var patternRe = regexp.MustCompile(`^[a-z0-9_.*-]{1,253}$`)
var wordRe = regexp.MustCompile(`^[a-z0-9_-]{1,63}$`)

// parsePattern validates a name pattern such as "review-*" or "*-preview.stg.example.com".
// "*" stands for any run of characters. A pattern must keep at least three literal letters or
// digits, so that nobody excludes an entire project by accident with "*" or "*.*".
func parsePattern(raw string) (Exclusion, error) {
	p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	for strings.Contains(p, "**") {
		p = strings.ReplaceAll(p, "**", "*")
	}
	if !patternRe.MatchString(p) {
		return Exclusion{}, errors.New("a pattern may contain letters, digits, hyphens, dots and * only")
	}
	literal := 0
	for _, c := range p {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			literal++
		}
	}
	if literal < 3 {
		return Exclusion{}, errors.New("pattern is too broad: keep at least three letters or digits besides the *")
	}
	if strings.HasPrefix(p, ".") || strings.HasSuffix(p, ".") || strings.Contains(p, "..") {
		return Exclusion{}, errors.New("pattern has an empty label")
	}
	return Exclusion{Kind: "pattern", Value: p}, nil
}

// MatchPattern reports whether a canonical hostname matches a name pattern.
// A pattern without a dot is compared with each label of the name, so "review-*" matches
// review-fix-search.stg.example.com (and x.review-1.example.com). A pattern with dots is compared
// with the whole name, where * may also span dots.
func MatchPattern(pattern, host string) bool {
	if !strings.Contains(pattern, ".") {
		for _, label := range strings.Split(host, ".") {
			if globMatch(pattern, label) {
				return true
			}
		}
		return false
	}
	return globMatch(pattern, host)
}

// globMatch matches s against a pattern in which only "*" is special.
func globMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, last)
}

// ParseExclusion detects and canonicalises an exclusion.
func ParseExclusion(raw string) (Exclusion, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return Exclusion{}, errors.New("not a valid CIDR range")
		}
		return Exclusion{Kind: "cidr", Value: netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked().String()}, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return Exclusion{Kind: "ip", Value: a.Unmap().String()}, nil
	}
	// "*.example.com" is the familiar way to write "everything under example.com"; any other use
	// of * is a name pattern.
	if rest := strings.TrimPrefix(s, "*."); strings.Contains(rest, "*") {
		return parsePattern(s)
	}
	h, err := CanonicalHost(strings.TrimPrefix(s, "*."))
	if err != nil {
		// A bare word or prefix such as "review-" is the most common slip: say how to write it.
		word := strings.ToLower(strings.Trim(s, "."))
		if !strings.Contains(word, ".") && wordRe.MatchString(word) {
			return Exclusion{}, fmt.Errorf("%q is not a full name. To exclude every name that starts with it, write %s* (with the star)", word, word)
		}
		return Exclusion{}, err
	}
	return Exclusion{Kind: "domain", Value: h}, nil
}

// Scope answers classification questions for one project.
type Scope struct {
	domains   []Target // root_domain and subdomain targets
	addrs     []netip.Addr
	prefixes  []netip.Prefix
	exDomains []string
	exPattern []string
	exAddrs   []netip.Addr
	exPrefix  []netip.Prefix
}

// New builds a Scope from stored (already canonical) targets and exclusions.
func New(targets []Target, exclusions []Exclusion) *Scope {
	s := &Scope{}
	for _, t := range targets {
		switch t.Type {
		case TypeRootDomain, TypeSubdomain:
			s.domains = append(s.domains, t)
		case TypeIP:
			if a, err := netip.ParseAddr(t.Value); err == nil {
				s.addrs = append(s.addrs, a)
			}
		case TypeCIDR:
			if p, err := netip.ParsePrefix(t.Value); err == nil {
				s.prefixes = append(s.prefixes, p)
			}
		}
	}
	for _, e := range exclusions {
		switch e.Kind {
		case "domain":
			s.exDomains = append(s.exDomains, e.Value)
		case "pattern":
			s.exPattern = append(s.exPattern, e.Value)
		case "ip":
			if a, err := netip.ParseAddr(e.Value); err == nil {
				s.exAddrs = append(s.exAddrs, a)
			}
		case "cidr":
			if p, err := netip.ParsePrefix(e.Value); err == nil {
				s.exPrefix = append(s.exPrefix, p)
			}
		}
	}
	return s
}

func within(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// ClassifyHost classifies a canonical hostname.
func (s *Scope) ClassifyHost(host string) string {
	for _, d := range s.exDomains {
		if within(host, d) {
			return Excluded
		}
	}
	for _, p := range s.exPattern {
		if MatchPattern(p, host) {
			return Excluded
		}
	}
	for _, t := range s.domains {
		if host == t.Value || (t.IncludeSubdomains && within(host, t.Value)) {
			return InScope
		}
	}
	return OutOfScope
}

// ClassifyAddr classifies an IP address. An address is in scope only when it was explicitly
// authorized; being resolved from an in-scope hostname does not make it so.
func (s *Scope) ClassifyAddr(a netip.Addr) string {
	a = a.Unmap()
	for _, e := range s.exAddrs {
		if e == a {
			return Excluded
		}
	}
	for _, p := range s.exPrefix {
		if p.Contains(a) {
			return Excluded
		}
	}
	for _, t := range s.addrs {
		if t == a {
			return InScope
		}
	}
	for _, p := range s.prefixes {
		if p.Contains(a) {
			return InScope
		}
	}
	return OutOfScope
}

// Addresses returns the authorized IPv4 addresses that can be probed directly: the single-address
// targets, and the members of the authorized ranges (without a range's network and broadcast
// address, and without anything excluded). At most limit addresses are returned in total; truncated
// reports whether the ranges hold more. ipv6 counts the IPv6 targets, which are not probed.
func (s *Scope) Addresses(limit int) (single, ranged []string, truncated bool, ipv6 int) {
	seen := map[netip.Addr]bool{}
	for _, a := range s.addrs {
		if !a.Is4() {
			ipv6++
			continue
		}
		if seen[a] || s.ClassifyAddr(a) != InScope {
			continue
		}
		seen[a] = true
		single = append(single, a.String())
	}
	for _, p := range s.prefixes {
		if !p.Addr().Is4() {
			ipv6++
			continue
		}
		first := p.Masked().Addr()
		hostBits := 32 - p.Bits()
		for a, n := first, uint64(0); p.Contains(a) && n < 1<<uint(hostBits); a, n = a.Next(), n+1 {
			// In a range of four or more, the first and last address are the network and broadcast address.
			if hostBits >= 2 && (n == 0 || n == 1<<uint(hostBits)-1) {
				continue
			}
			if seen[a] || s.ClassifyAddr(a) != InScope {
				continue
			}
			if limit > 0 && len(single)+len(ranged) >= limit {
				return single, ranged, true, ipv6
			}
			seen[a] = true
			ranged = append(ranged, a.String())
		}
	}
	return single, ranged, false, ipv6
}

// ExcludedNetworks returns the excluded addresses and ranges, for programs that enforce a deny
// list themselves.
func (s *Scope) ExcludedNetworks() []string {
	out := make([]string, 0, len(s.exAddrs)+len(s.exPrefix))
	for _, a := range s.exAddrs {
		out = append(out, a.String())
	}
	for _, p := range s.exPrefix {
		out = append(out, p.String())
	}
	return out
}

// Seeds returns the domains that subdomain enumeration may start from.
func (s *Scope) Seeds() []string {
	var out []string
	for _, t := range s.domains {
		if t.Type == TypeRootDomain || t.IncludeSubdomains {
			if s.ClassifyHost(t.Value) == InScope {
				out = append(out, t.Value)
			}
		}
	}
	return out
}

// Hosts returns every authorized hostname target that is not excluded.
func (s *Scope) Hosts() []string {
	var out []string
	for _, t := range s.domains {
		if s.ClassifyHost(t.Value) == InScope {
			out = append(out, t.Value)
		}
	}
	return out
}
