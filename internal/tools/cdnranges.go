package tools

import (
	"net/netip"
	"regexp"
	"strings"
)

// Extra CDN/WAF address ranges, for providers that the detection built into dnsx/httpx (the
// ProjectDiscovery cdncheck data) does not know. A host whose address falls in one of these ranges
// is shown as "behind <provider>" and is not port-scanned.
//
// ArvanCloud: snapshot of https://www.arvancloud.ir/en/ips.txt taken on 2026-12-07 (owner request).
// Providers change their ranges; operators can add or override ranges without a code change under
// Tools → dnsx → "Additional CDN/WAF ranges".
var builtinCDNRanges = map[string][]string{
	"arvancloud": {
		"185.143.232.0/22", "188.229.116.16/30", "94.101.182.0/27", "2.144.3.128/28", "37.32.16.0/27", "37.32.17.0/27",
		"37.32.18.0/27", "37.32.19.0/27", "185.215.232.0/22", "178.131.120.48/28", "94.101.183.0/28", "78.157.36.112/28",
		"95.38.61.80/28", "193.24.119.0/29",
	},
}

type cdnRange struct {
	name   string
	prefix netip.Prefix
}

var builtinCDN = func() []cdnRange {
	var out []cdnRange
	for name, list := range builtinCDNRanges {
		for _, c := range list {
			out = append(out, cdnRange{name, netip.MustParsePrefix(c)})
		}
	}
	return out
}()

var cdnRangeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,29}=[0-9a-fA-F:.]{2,45}/\d{1,3}$`)

// validCDNRange checks a custom entry of the form "provider=CIDR", for example "mycdn=203.0.113.0/24".
func validCDNRange(s string) bool {
	if !cdnRangeRe.MatchString(s) {
		return false
	}
	_, err := netip.ParsePrefix(s[strings.IndexByte(s, '=')+1:])
	return err == nil
}

// MatchCDN returns the provider whose range contains one of the addresses, or "". custom holds
// validated "provider=CIDR" entries, which are checked before the built-in ranges.
func MatchCDN(addrs []string, custom []string) string {
	var ranges []cdnRange
	for _, c := range custom {
		if i := strings.IndexByte(c, '='); i > 0 {
			if p, err := netip.ParsePrefix(c[i+1:]); err == nil {
				ranges = append(ranges, cdnRange{c[:i], p.Masked()})
			}
		}
	}
	ranges = append(ranges, builtinCDN...)
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		for _, r := range ranges {
			if r.prefix.Contains(ip) {
				return r.name
			}
		}
	}
	return ""
}

// BuiltinCDNProviders lists the providers with built-in extra ranges and how many ranges each has.
func BuiltinCDNProviders() map[string]int {
	out := map[string]int{}
	for name, list := range builtinCDNRanges {
		out[name] = len(list)
	}
	return out
}
