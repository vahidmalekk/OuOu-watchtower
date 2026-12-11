package tools

// The virtual host scan is implemented in Watchtower itself (internal/vhost): there is no external
// program. It asks a web server for the same page under different names and reports the names that
// get a page of their own.
var vhostDescriptor = Descriptor{
	ID:             "vhost",
	Name:           "Virtual host scan",
	Module:         ModuleVHost,
	Description:    "Looks for sites that a web server of yours serves under a name DNS does not point at it: hidden sites that do not resolve at all, and origin servers that answer directly for a name whose DNS points at a CDN. For every address that is not behind a CDN or WAF it repeats one request with each hostname known for the project, and with a word list, as the Host header. Active: it sends many requests to each address. Note — word list: it has none of its own; it uses the dnsx brute force list (the built-in list plus your own words, set under “dnsx brute force” on this page), and only when the option below is on. Note — CDN: only addresses that are direct (not behind a CDN or WAF) are scanned, because behind a CDN the address belongs to the provider; a name whose DNS points at a CDN is still tried on your direct addresses, which is how an origin server reachable around its CDN is found.",
	Builtin:        true,
	Intrusiveness:  Probe,
	OutputFormat:   "built-in",
	PinnedVersion:  "built-in",
	License:        "Apache-2.0 (part of Watchtower)",
	Homepage:       "https://github.com/vahidmalekk/OuOu-watchtower",
	Targets:        TargetsNames,
	DefaultEnabled: true,
	DisableEffect:  "Sites that are only reachable by name on a known address, and origin servers reachable around their CDN, are no longer found. Results already stored stay until the hosts are deleted.",
	Options: []Option{
		{Key: "use_wordlist", Label: "Also try the brute-force word list", Help: "Besides every hostname known for the project, try the words of the dnsx brute force list under the domains each address serves. That list is the built-in one plus “Your own word list”, both set under “dnsx brute force” on this page; a word you add there is tried here too. Off: only hostnames already known for the project are tried.", Type: "bool", Default: true},
		{Key: "max_addresses", Label: "Addresses per scan", Help: "Upper bound on the web server addresses checked in one scan. When there are more, a different selection is checked each time.", Type: "int", Min: 1, Max: 500, Default: 40},
		{Key: "rate_limit", Label: "Rate limit (requests/second)", Help: "Upper bound on requests per second, over all addresses together.", Type: "int", Min: 1, Max: 500, Default: 40},
		{Key: "threads", Label: "Concurrency per address", Help: "Concurrent requests to one address. Four addresses are checked at a time.", Type: "int", Min: 1, Max: 20, Default: 5},
		{Key: "timeout_seconds", Label: "Timeout (seconds)", Help: "How long to wait for one response.", Type: "int", Min: 2, Max: 30, Default: 8},
		{Key: "max_minutes", Label: "Time limit (minutes)", Help: "The step stops after this long and keeps what it found. Addresses it did not reach are checked in a later scan.", Type: "int", Min: 1, Max: 240, Default: 20},
	},
}

// MaxVHostCandidates bounds the names tried on one address.
const MaxVHostCandidates = 5000
