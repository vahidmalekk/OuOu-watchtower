package tools

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Adapters written against dnsx v1.3.1 as observed on 2026-12-07:
//
//	dnsx -json -omit-raw -a -aaaa -cname -mx -ns -txt   (hosts on stdin)
//	  -> {"host":"www.example.com","a":["192.0.2.10"],"aaaa":[...],"cname":[...],"status_code":"NOERROR"}
//	  Hosts with no records in the answer produce no line at all.
//	dnsx -json -omit-raw -rcode nxdomain                 (hosts on stdin)
//	  -> {"host":"gone.example.com","status_code":"NXDOMAIN"}   (only authoritative "no such name")
//	dnsx -json -omit-raw -a -d <domain> -w <wordlist>    (brute force)
//	dnsx exits 0 even when queries fail; failures appear only as missing lines and a warning on stderr.
var dnsxOptions = []Option{
	{Key: "resolvers", Label: "Resolvers", Help: "DNS servers to query, one per line (IP or IP:port). Leave empty to use dnsx's built-in public resolver list.", Type: "list", Item: "resolver", Max: 20, Default: []string{}},
	{Key: "extra_cdn_ranges", Label: "Additional CDN/WAF ranges", Help: "Address ranges of CDN or WAF providers that are not recognised automatically, one per line as provider=range, for example mycdn=203.0.113.0/24. Hosts in these ranges are shown as behind that provider and are not port-scanned. ArvanCloud's published ranges are already built in.", Type: "list", Item: "cdnrange", Max: 200, Default: []string{}},
	{Key: "threads", Label: "Concurrency", Help: "Concurrent DNS queries.", Type: "int", Min: 1, Max: 200, Default: 25},
	{Key: "rate_limit", Label: "Rate limit (queries/second)", Help: "0 disables the limit.", Type: "int", Min: 0, Max: 5000, Default: 200},
	{Key: "retries", Label: "Attempts per query", Help: "How many times a query is tried before it counts as failed.", Type: "int", Min: 1, Max: 5, Default: 2},
	{Key: "query_timeout_seconds", Label: "Query timeout (seconds)", Help: "How long to wait for one DNS answer.", Type: "int", Min: 1, Max: 30, Default: 5},
}

var dnsxDescriptor = Descriptor{
	ID:             "dnsx",
	Name:           "dnsx",
	Module:         ModuleDNSResolve,
	Description:    "Resolves hostnames and collects A, AAAA, CNAME, MX, NS and TXT records. Also used to confirm that a name no longer exists and to detect wildcard DNS.",
	Binary:         "dnsx",
	Intrusiveness:  DNS,
	OutputFormat:   "JSON Lines",
	PinnedVersion:  "1.3.1",
	License:        "MIT",
	Homepage:       "https://github.com/projectdiscovery/dnsx",
	DefaultEnabled: true,
	DisableEffect:  "Discovered subdomains are no longer verified, DNS records are not collected, and DNS and IP changes and asset inactivity cannot be detected.",
	Options:        dnsxOptions,
}

var dnsxBruteDescriptor = Descriptor{
	ID:               "dnsx-bruteforce",
	Name:             "dnsx brute force",
	Module:           ModuleSubdomainEnum,
	Description:      "Finds subdomains by resolving a built-in list of common names (www, api, mail, …) under each authorized domain. Active: it sends DNS queries for names that may not exist.",
	Binary:           "dnsx",
	Intrusiveness:    DNS,
	OutputFormat:     "JSON Lines",
	PinnedVersion:    "1.3.1",
	License:          "MIT",
	Homepage:         "https://github.com/projectdiscovery/dnsx",
	DefaultEnabled:   true,
	DisableEffect:    "Subdomains that no passive source knows about are no longer found by guessing common names.",
	SharesConfigWith: "dnsx",
	Options:          []Option{},
}

func dnsxCommon(cfg Config) []string {
	args := []string{"-silent", "-duc", "-nc", "-json", "-omit-raw",
		"-t", strconv.Itoa(cfg.Int("threads")),
		"-retry", strconv.Itoa(cfg.Int("retries")),
		"-timeout", strconv.Itoa(cfg.Int("query_timeout_seconds")) + "s"}
	if n := cfg.Int("rate_limit"); n > 0 {
		args = append(args, "-rl", strconv.Itoa(n))
	}
	if r := cfg.List("resolvers"); len(r) > 0 {
		args = append(args, "-r", strings.Join(r, ","))
	}
	return args
}

func hostList(hosts []string) (string, error) {
	var b strings.Builder
	for _, h := range hosts {
		if !isSafeHost(h) {
			return "", errors.New("refusing to run dnsx: input contains a value that is not a canonical hostname")
		}
		b.WriteString(h)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// DnsxRecordsInvocation resolves hosts and returns all record types Watchtower tracks.
func DnsxRecordsInvocation(binDir, dir string, hosts []string, cfg Config) (Invocation, error) {
	list, err := hostList(hosts)
	if err != nil {
		return Invocation{}, err
	}
	// -cdn classifies the answer addresses against known CDN/WAF ranges (an offline lookup).
	args := append(dnsxCommon(cfg), "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-cdn")
	return Invocation{Path: binDir + "/dnsx", Args: args, Dir: dir, Stdin: strings.NewReader(list)}, nil
}

// DnsxNXDomainInvocation reports which of hosts authoritatively do not exist.
func DnsxNXDomainInvocation(binDir, dir string, hosts []string, cfg Config) (Invocation, error) {
	list, err := hostList(hosts)
	if err != nil {
		return Invocation{}, err
	}
	args := append(dnsxCommon(cfg), "-rcode", "nxdomain")
	return Invocation{Path: binDir + "/dnsx", Args: args, Dir: dir, Stdin: strings.NewReader(list)}, nil
}

// DnsxBruteInvocation resolves every wordlist entry under domain.
func DnsxBruteInvocation(binDir, dir, domain string, cfg Config) (Invocation, error) {
	if !isSafeHost(domain) {
		return Invocation{}, errors.New("refusing to run dnsx: domain is not a canonical hostname")
	}
	wl := filepath.Join(dir, "wordlist.txt")
	if err := os.WriteFile(wl, []byte(strings.Join(Wordlist, "\n")+"\n"), 0o600); err != nil {
		return Invocation{}, err
	}
	args := append(dnsxCommon(cfg), "-a", "-aaaa", "-cname", "-d", domain, "-w", wl)
	return Invocation{Path: binDir + "/dnsx", Args: args, Dir: dir}, nil
}

// ParseDnsxLine converts one dnsx JSON line into a finding.
func ParseDnsxLine(line []byte) (Finding, bool) {
	var r struct {
		Host    string   `json:"host"`
		Status  string   `json:"status_code"`
		A       []string `json:"a"`
		AAAA    []string `json:"aaaa"`
		CNAME   []string `json:"cname"`
		MX      []string `json:"mx"`
		NS      []string `json:"ns"`
		TXT     []string `json:"txt"`
		CDN     bool     `json:"cdn"`
		CDNName string   `json:"cdn-name"`
	}
	if err := json.Unmarshal(line, &r); err != nil || r.Host == "" {
		return Finding{}, false
	}
	f := Finding{Host: r.Host, Status: strings.ToUpper(r.Status), Records: map[string][]string{}, CDNName: strings.ToLower(strings.TrimSpace(r.CDNName))}
	if r.CDN && f.CDNName == "" {
		f.CDNName = "unknown provider"
	}
	add := func(t string, v []string) {
		if len(v) > 0 {
			f.Records[t] = v
		}
	}
	add("A", r.A)
	add("AAAA", r.AAAA)
	add("CNAME", r.CNAME)
	add("MX", r.MX)
	add("NS", r.NS)
	add("TXT", r.TXT)
	return f, true
}

// Wordlist is the built-in list of common subdomain labels used by the brute-force tool.
// It is deliberately short: this is a low-noise check, not an exhaustive dictionary attack.
var Wordlist = strings.Fields(`
www mail webmail smtp imap pop pop3 mx mx1 mx2 ns ns1 ns2 ns3 dns dns1 dns2 ftp sftp ssh vpn remote gateway gw
api api2 app apps web portal intranet extranet internal admin administrator dashboard panel cpanel manage console
dev devel develop staging stage test testing qa uat demo sandbox beta alpha preview preprod prod production
git gitlab github svn jenkins ci cd build deploy registry docker k8s kube grafana prometheus kibana monitor status
sso auth login id identity accounts account oauth idp ldap secure
shop store pay payment payments billing checkout cart order orders
blog news media static assets cdn img images files upload uploads download downloads docs doc wiki help support kb
m mobile wap chat meet video voip sip conference
db database mysql postgres sql mongo redis elastic search cache queue mq
backup old new legacy archive mirror proxy lb edge origin cloud s3 storage
crm erp hr jira confluence helpdesk ticket tickets service services autodiscover owa exchange lync
`)
