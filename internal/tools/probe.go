package tools

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Adapters written against httpx v1.13.1 and naabu v2.8.0 as observed on 2026-12-07:
//   httpx -json -sc -title -server -td -cdn -ip -probe -l <file>
//     -> {"input":"web.example.com:8080","url":"http://web.example.com:8080","status_code":200,"title":"…",
//         "webserver":"nginx/1.30.6","tech":["Nginx:1.30.6","PHP:8.3.1"],"host_ip":"…","failed":false}
//     -> {"input":"dead.example.com","url":"http://dead.example.com","status_code":0,"failed":true,"error":"…"}
//        (with -probe, hosts that did not answer are reported too). CDN/WAF: "cdn":true,"cdn_name":"cloudflare".
//   naabu -json -s c -list <file> -p 80,443 | -tp 1000 | -tp 100
//     -> {"host":"web.example.com","ip":"203.0.113.9","port":80,"protocol":"tcp"}   (open ports only)
//   Both exit 0 when nothing answers.

var httpxDescriptor = Descriptor{
	ID:             "httpx",
	Name:           "httpx",
	Module:         ModuleHTTPProbe,
	Description:    "Requests the web pages of verified in-scope hostnames: HTTP status, page title, web server and technologies (Wappalyzer fingerprints). Also reports a CDN or WAF in front of the host. Active: it connects to the hosts.",
	Binary:         "httpx",
	Intrusiveness:  Probe,
	OutputFormat:   "JSON Lines",
	PinnedVersion:  "1.13.1",
	License:        "MIT",
	Homepage:       "https://github.com/projectdiscovery/httpx",
	DefaultEnabled: true,
	DisableEffect:  "Hosts are no longer checked for a web server: no HTTP status, no page title and no technology detection, so filtering by technology stops working for new hosts.",
	Options: []Option{
		{Key: "extra_ports", Label: "Additional ports to probe", Help: "Ports 80 and 443 and every open port found by the port scan are probed. List further ports here, one per line.", Type: "list", Item: "port", Max: 20, Default: []string{}},
		{Key: "follow_redirects", Label: "Follow redirects", Help: "On by default: a host that answers with a redirect is reported with the status code, title and technologies of the page the redirect leads to (up to 5 redirects), and the address it ended at is shown next to it. A redirect to an internal address is never followed. Off: the redirect itself is reported (301, 302, …).", Type: "bool", Default: true},
		{Key: "threads", Label: "Concurrency", Help: "Concurrent requests.", Type: "int", Min: 1, Max: 100, Default: 20},
		{Key: "rate_limit", Label: "Rate limit (requests/second)", Help: "Upper bound on requests sent per second.", Type: "int", Min: 1, Max: 500, Default: 50},
		{Key: "timeout_seconds", Label: "Timeout (seconds)", Help: "How long to wait for one response.", Type: "int", Min: 3, Max: 30, Default: 8},
	},
}

var naabuDescriptor = Descriptor{
	ID:             "naabu",
	Name:           "naabu",
	Module:         ModulePortScan,
	Description:    "Finds open TCP ports on verified in-scope hostnames with ordinary connection attempts (no raw packets, no special privileges). Hosts behind a CDN or WAF are not scanned: the ports would be the provider's, not yours.",
	Binary:         "naabu",
	Intrusiveness:  Probe,
	OutputFormat:   "JSON Lines",
	PinnedVersion:  "2.8.0",
	License:        "MIT",
	Homepage:       "https://github.com/projectdiscovery/naabu",
	DefaultEnabled: true,
	DisableEffect:  "Open ports are no longer discovered or monitored, and services cannot be guessed from port numbers.",
	Options: []Option{
		{Key: "top_1000", Label: "Scan the 1000 most common ports", Help: "On by default. Off: only the 100 most common ports (about ten times faster and quieter).", Type: "bool", Default: true},
		{Key: "ports", Label: "Scan exactly these ports", Help: "Overrides the choice above. One port or range per line, for example 22, 80, 8000-8100.", Type: "list", Item: "port", Max: 100, Default: []string{}},
		{Key: "rate", Label: "Rate (connection attempts/second)", Help: "Lower values are gentler on the target and on this host.", Type: "int", Min: 10, Max: 5000, Default: 300},
		{Key: "workers", Label: "Concurrency", Help: "Parallel workers.", Type: "int", Min: 1, Max: 100, Default: 25},
		{Key: "timeout_ms", Label: "Timeout (milliseconds)", Help: "How long to wait for a port to answer.", Type: "int", Min: 200, Max: 5000, Default: 1000},
		{Key: "retries", Label: "Attempts per port", Help: "How often a port is tried before it counts as closed.", Type: "int", Min: 1, Max: 5, Default: 2},
	},
}

// validPort reports whether s is a port or a port range within 1-65535.
func validPort(s string) bool {
	parts := strings.SplitN(s, "-", 2)
	prev := 0
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || n < prev || len(p) > 5 {
			return false
		}
		prev = n
	}
	return true
}

// PlainHTTPTarget is the probe target that asks for plain HTTP on a port where httpx would otherwise
// only try HTTPS. Observed with httpx v1.13.1: for "host:443" it tries HTTPS on 443 and then falls
// back to plain HTTP on port 80, never to plain HTTP on 443; with -nfs and "http://host:443" it asks
// exactly that.
func PlainHTTPTarget(host string, port int) string {
	return "http://" + host + ":" + strconv.Itoa(port)
}

// writeTargets accepts "host", "host:port" and "http://host:port" (see PlainHTTPTarget).
func writeTargets(dir string, lines []string) (string, error) {
	for _, l := range lines {
		host := strings.TrimPrefix(l, "http://")
		if i := strings.LastIndexByte(host, ':'); i >= 0 {
			port := host[i+1:]
			host = host[:i]
			if !validPort(port) || strings.Contains(port, "-") {
				return "", errors.New("refusing to run: a target has an invalid port")
			}
		} else if host != l {
			return "", errors.New("refusing to run: a target with a scheme needs a port")
		}
		if !isSafeHost(host) {
			return "", errors.New("refusing to run: a target is not a canonical hostname")
		}
	}
	path := filepath.Join(dir, "targets.txt")
	return path, os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
}

// InternalRanges are the address ranges a probe must not be led into by a redirect: loopback,
// private, link-local (cloud metadata lives there), carrier-grade NAT and their IPv6 counterparts.
var InternalRanges = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"::1/128", "fc00::/7", "fe80::/10"}

// HttpxInvocation probes the given targets ("host" or "host:port"). resolvers are the DNS servers
// configured for dnsx, so that the probe resolves names the same way the resolution step did;
// empty means the system resolver.
//
// With follow_redirects the answer is that of the page a redirect leads to.
//
// httpx is always given a deny list: the addresses and ranges the project excluded (excluded), and,
// unless allowInternal is set, the internal ranges. It refuses to connect to them whatever a name
// resolves to when it asks and wherever a redirect points, and then reports the redirect itself.
// (Observed with httpx v1.13.1: with -fr and -deny the denied redirect target received no request.)
func HttpxInvocation(binDir, dir string, targets []string, cfg Config, resolvers []string, allowInternal bool, excluded []string) (Invocation, error) {
	deny, err := denyList(excluded, allowInternal)
	if err != nil {
		return Invocation{}, errors.New("refusing to run httpx: " + err.Error())
	}
	file, err := writeTargets(dir, targets)
	if err != nil {
		return Invocation{}, err
	}
	// -nfs: a target written with a scheme is asked with exactly that scheme (targets without one are
	// still tried with HTTPS first and plain HTTP after).
	args := []string{"-l", file, "-silent", "-duc", "-nc", "-json", "-sc", "-title", "-server", "-td", "-cdn", "-ip", "-probe", "-no-stdin", "-nfs",
		"-retries", "1",
		"-t", strconv.Itoa(cfg.Int("threads")),
		"-rl", strconv.Itoa(cfg.Int("rate_limit")),
		"-timeout", strconv.Itoa(cfg.Int("timeout_seconds"))}
	if cfg.Bool("follow_redirects") {
		args = append(args, "-fr", "-maxr", "5")
	}
	if len(deny) > 0 {
		args = append(args, "-deny", strings.Join(deny, ","))
	}
	if len(resolvers) > 0 {
		for _, r := range resolvers {
			if !resolverRe.MatchString(r) {
				return Invocation{}, errors.New("refusing to run httpx: a resolver is not an IP address")
			}
		}
		args = append(args, "-r", strings.Join(resolvers, ","))
	}
	return Invocation{Path: binDir + "/httpx", Args: args, Dir: dir}, nil
}

// NaabuInvocation scans IP addresses with TCP connect scans. It is given the addresses Watchtower
// resolved itself (never hostnames), so the port scan sees exactly the hosts the DNS step saw.
func NaabuInvocation(binDir, dir string, addrs []string, cfg Config) (Invocation, error) {
	for _, a := range addrs {
		if _, err := netip.ParseAddr(a); err != nil {
			return Invocation{}, errors.New("refusing to run naabu: a target is not an IP address")
		}
	}
	file := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(file, []byte(strings.Join(addrs, "\n")+"\n"), 0o600); err != nil {
		return Invocation{}, err
	}
	args := []string{"-list", file, "-json", "-silent", "-duc", "-nc", "-s", "c", "-ec",
		"-c", strconv.Itoa(cfg.Int("workers")),
		"-rate", strconv.Itoa(cfg.Int("rate")),
		"-timeout", strconv.Itoa(cfg.Int("timeout_ms")) + "ms",
		"-retries", strconv.Itoa(cfg.Int("retries"))}
	switch ports := cfg.List("ports"); {
	case len(ports) > 0:
		args = append(args, "-p", strings.Join(ports, ","))
	case cfg.Bool("top_1000"):
		args = append(args, "-tp", "1000")
	default:
		args = append(args, "-tp", "100")
	}
	return Invocation{Path: binDir + "/naabu", Args: args, Dir: dir}, nil
}

// ParseHttpxLine converts one httpx JSON line.
func ParseHttpxLine(line []byte) (Finding, bool) {
	var r struct {
		Input      string   `json:"input"`
		URL        string   `json:"url"`
		StatusCode int      `json:"status_code"`
		Title      string   `json:"title"`
		Server     string   `json:"webserver"`
		Tech       []string `json:"tech"`
		Failed     bool     `json:"failed"`
		CDN        bool     `json:"cdn"`
		CDNName    string   `json:"cdn_name"`
		HostIP     string   `json:"host_ip"`
		FinalURL   string   `json:"final_url"`
	}
	if err := json.Unmarshal(line, &r); err != nil || r.Input == "" {
		return Finding{}, false
	}
	host := strings.TrimPrefix(strings.TrimPrefix(r.Input, "http://"), "https://")
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	f := Finding{Host: host, URL: r.URL, StatusCode: r.StatusCode, Title: r.Title, Server: r.Server, Failed: r.Failed || r.StatusCode == 0,
		CDNChecked: true, CDNName: strings.ToLower(r.CDNName), IP: r.HostIP}
	// Only a web address is kept as "where the redirect ended"; anything else is ignored.
	if fu := strings.TrimSpace(r.FinalURL); fu != r.URL && (strings.HasPrefix(fu, "http://") || strings.HasPrefix(fu, "https://")) {
		f.FinalURL = fu
	}
	if r.CDN && f.CDNName == "" {
		f.CDNName = "unknown provider"
	}
	seen := map[string]bool{}
	for _, t := range r.Tech {
		t = strings.TrimSpace(t)
		if t != "" && len(t) <= 80 && !seen[t] {
			seen[t] = true
			f.Tech = append(f.Tech, t)
		}
	}
	sort.Strings(f.Tech)
	return f, true
}

// ParseNaabuLine converts one naabu JSON line (an open port).
func ParseNaabuLine(line []byte) (Finding, bool) {
	var r struct {
		Host string `json:"host"`
		IP   string `json:"ip"`
		Port int    `json:"port"`
	}
	if err := json.Unmarshal(line, &r); err != nil || r.Port < 1 || r.Port > 65535 || (r.Host == "" && r.IP == "") {
		return Finding{}, false
	}
	return Finding{Host: r.Host, IP: r.IP, Port: r.Port}, true
}

// PortService is the service usually found on a TCP port. It is a guess from the port number,
// not an identification, and the UI says so.
var PortService = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
	389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
	2049: "nfs", 2375: "docker", 2376: "docker", 3000: "http-alt", 3306: "mysql", 3389: "rdp", 5000: "http-alt", 5432: "postgresql", 5601: "kibana",
	5672: "amqp", 5900: "vnc", 6379: "redis", 6443: "kubernetes-api", 8000: "http-alt", 8080: "http-alt", 8443: "https-alt", 8888: "http-alt",
	9000: "http-alt", 9090: "http-alt", 9092: "kafka", 9200: "elasticsearch", 11211: "memcached", 15672: "rabbitmq-management", 27017: "mongodb",
}

// Services builds the lower-case filter names of a host: recognised technologies (without their
// version), the web server product, and the usual service of each open port.
func Services(tech []string, server string, ports []int32) []string {
	set := map[string]bool{}
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && len(s) <= 60 {
			set[s] = true
		}
	}
	for _, t := range tech {
		add(strings.SplitN(t, ":", 2)[0])
	}
	add(strings.SplitN(server, "/", 2)[0])
	for _, p := range ports {
		add(PortService[int(p)])
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// denyList is what a probing program must never connect to: the project's excluded addresses and
// ranges and, unless allowInternal, the internal ranges. Every entry is checked to be an address or
// a range, so nothing else reaches a command line.
func denyList(excluded []string, allowInternal bool) ([]string, error) {
	var out []string
	if !allowInternal {
		out = append(out, InternalRanges...)
	}
	for _, e := range excluded {
		if _, err := netip.ParsePrefix(e); err != nil {
			if _, err := netip.ParseAddr(e); err != nil {
				return nil, fmt.Errorf("%q is not an address or a range", e)
			}
		}
		out = append(out, e)
	}
	return out, nil
}
