package tools

import (
	"encoding/json"
	"errors"
	"net/netip"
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
	{Key: "authoritative", Label: "Ask each domain's own name servers first", Help: "Before a scan resolves anything, Watchtower looks up the name servers of every authorized domain (what dig NS example.com shows) and sends that domain's queries straight to them: the wildcard check, the brute force and the resolution of hostnames. Their answers are first-hand and are not rate-limited the way public resolvers are. Whatever they cannot answer, such as an alias that leaves the domain, goes to the resolvers below. Off: only the resolvers below are used.", Type: "bool", Default: true},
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
	Targets:          TargetsNames,
	DefaultEnabled: true,
	DisableEffect:  "Discovered subdomains are no longer verified, DNS records are not collected, and DNS and IP changes and asset inactivity cannot be detected.",
	Options:        dnsxOptions,
}

var dnsxBruteDescriptor = Descriptor{
	ID:               "dnsx-bruteforce",
	Name:             "dnsx brute force",
	Module:           ModuleSubdomainEnum,
	Description:      "Finds subdomains by resolving a list of names (www, api, mail, …) under each authorized domain: a built-in list of common names, your own word list, or both. Active: it sends DNS queries for names that may not exist.",
	Binary:           "dnsx",
	Intrusiveness:    DNS,
	OutputFormat:     "JSON Lines",
	PinnedVersion:    "1.3.1",
	License:          "MIT",
	Homepage:         "https://github.com/projectdiscovery/dnsx",
	Targets:          TargetsNames,
	DefaultEnabled:   true,
	DisableEffect:    "Subdomains that no passive source knows about are no longer found by guessing common names.",
	SharesConfigWith: "dnsx",
	Options: []Option{
		{Key: "use_builtin", Label: "Use the built-in word list", Help: "A list of common subdomain names that comes with Watchtower.", Type: "bool", Default: true},
		{Key: "custom_words", Label: "Your own word list", Help: "One word per line, for example dev or api.dev. Each is tried as a subdomain of every authorized domain, in addition to the built-in list if that is on. Three DNS queries are sent per word and domain.", Type: "list", Item: "label", Max: MaxCustomWords, Default: []string{}},
	},
}

// What kind of target a tool works on (Descriptor.Targets).
const (
	TargetsNames     = "names"
	TargetsAddresses = "addresses"
)

// The reverse lookup is dnsx asked for PTR records. Observed with dnsx v1.3.1:
//
//	dnsx -json -omit-raw -ptr          (addresses on stdin)
//	  -> {"host":"8.8.8.8","ptr":["dns.google"],"status_code":"NOERROR"}
//	  An address without a PTR record produces no line.
var dnsxPTRDescriptor = Descriptor{
	ID:               "dnsx-ptr",
	Name:             "Reverse DNS (PTR)",
	Module:           ModuleDNSResolve,
	Description:      "For the IP address and range targets of a project: asks DNS which hostname each scanned address claims to be (its PTR record). The names are recorded with the address; a name outside the project's scope is listed as out of scope and is not scanned unless you add it as a target.",
	Binary:           "dnsx",
	Intrusiveness:    DNS,
	OutputFormat:     "JSON Lines",
	PinnedVersion:    "1.3.1",
	License:          "MIT",
	Homepage:         "https://github.com/projectdiscovery/dnsx",
	Targets:          TargetsAddresses,
	DefaultEnabled:   true,
	DisableEffect:    "The hostnames that address targets point back to are no longer looked up.",
	SharesConfigWith: "dnsx",
	Options:          []Option{},
}

// DnsxPTRInvocation asks for the PTR records of IPv4 addresses.
func DnsxPTRInvocation(binDir, dir string, addrs []string, cfg Config) (Invocation, error) {
	var b strings.Builder
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil || !ip.Is4() {
			return Invocation{}, errors.New("refusing to run dnsx: a reverse lookup target is not an IPv4 address")
		}
		b.WriteString(ip.String())
		b.WriteByte('\n')
	}
	args := append(dnsxCommon(cfg), "-ptr")
	return Invocation{Path: binDir + "/dnsx", Args: args, Dir: dir, Stdin: strings.NewReader(b.String())}, nil
}

// MaxCustomWords bounds the operator's own brute-force word list.
const MaxCustomWords = 30000

// BruteWords returns the words to try: the built-in list (unless switched off) followed by the
// operator's own words, without duplicates. own is the brute-force tool's own configuration.
func BruteWords(own Config) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ws []string) {
		for _, w := range ws {
			if !seen[w] {
				seen[w] = true
				out = append(out, w)
			}
		}
	}
	if builtin, set := own["use_builtin"].(bool); !set || builtin {
		add(Wordlist)
	}
	add(own.List("custom_words"))
	return out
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

// DnsxLookupInvocation asks for one record type ("ns" or "a") of hosts. It is how a scan finds the
// name servers of the authorized domains and their addresses.
func DnsxLookupInvocation(binDir, dir string, hosts []string, cfg Config, recordType string) (Invocation, error) {
	if recordType != "ns" && recordType != "a" {
		return Invocation{}, errors.New("refusing to run dnsx: unsupported record type")
	}
	list, err := hostList(hosts)
	if err != nil {
		return Invocation{}, err
	}
	args := append(dnsxCommon(cfg), "-"+recordType)
	return Invocation{Path: binDir + "/dnsx", Args: args, Dir: dir, Stdin: strings.NewReader(list)}, nil
}

// WithResolvers returns a copy of a dnsx configuration that queries exactly these servers. Entries
// that are not an IP address (optionally with a port) are dropped; with none left the configuration
// is returned unchanged.
func WithResolvers(cfg Config, servers []string) Config {
	var ok []string
	for _, s := range servers {
		if resolverRe.MatchString(s) {
			ok = append(ok, s)
		}
	}
	if len(ok) == 0 {
		return cfg
	}
	out := Config{}
	for k, v := range cfg {
		out[k] = v
	}
	out["resolvers"] = ok
	return out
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

// DnsxBruteInvocation resolves every word under domain. cfg is dnsx's configuration; words come from
// BruteWords and are checked again here, because they end up in a file the program reads.
func DnsxBruteInvocation(binDir, dir, domain string, cfg Config, words []string) (Invocation, error) {
	if !isSafeHost(domain) {
		return Invocation{}, errors.New("refusing to run dnsx: domain is not a canonical hostname")
	}
	if len(words) == 0 {
		return Invocation{}, errors.New("the word list is empty")
	}
	for _, w := range words {
		if !labelRe.MatchString(w) {
			return Invocation{}, errors.New("refusing to run dnsx: the word list contains a value that is not a subdomain label")
		}
	}
	wl := filepath.Join(dir, "wordlist.txt")
	if err := os.WriteFile(wl, []byte(strings.Join(words, "\n")+"\n"), 0o600); err != nil {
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
		PTR     []string `json:"ptr"`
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
	add("PTR", r.PTR)
	return f, true
}

// Wordlist is the built-in list of common subdomain labels used by the brute-force tool. It covers
// the names seen most often in practice; an operator who wants an exhaustive dictionary adds one as
// the tool's own word list.
var Wordlist = strings.Fields(`
www www1 www2 www3 web web1 web2 web3 site sites home main origin origin-www
mail mail1 mail2 mail3 webmail email smtp smtp1 smtp2 imap pop pop3 mx mx1 mx2 mx3 relay mta exchange owa autodiscover autoconfig mailgw mailer newsletter lists
ns ns1 ns2 ns3 ns4 dns dns1 dns2 ntp time whois
ftp sftp ftps ssh vpn vpn1 vpn2 remote rdp citrix gateway gw gw1 gw2 fw firewall router proxy proxy1 proxy2 lb lb1 lb2 edge edge1 edge2 waf nat bastion jump
api api1 api2 api3 apis api-dev api-test api-staging api-stage api-prod api-v1 api-v2 rest graphql rpc grpc ws wss socket websocket gateway-api apigw backend back front frontend bff
app app1 app2 app3 apps application webapp mobile m wap pwa ios android
portal portal2 intranet extranet internal private corp corporate office staff employee partners partner clients client customer customers members member my me user users profile
admin admin1 admin2 administrator adm root manage manager management console control panel cpanel whm plesk directadmin webmin dashboard dash backoffice bo cms wp wordpress joomla drupal
dev dev1 dev2 dev3 devel develop development staging stage stg test test1 test2 test3 testing tst qa qa1 qa2 uat sit demo demo1 demo2 sandbox sbx beta alpha preview pre preprod pre-prod prod production live canary lab labs local
git gitlab github bitbucket gitea svn repo repos code source ci cd jenkins build builds deploy runner pipeline artifacts artifactory nexus registry docker harbor k8s kube kubernetes rancher openshift argocd helm swarm portainer
monitor monitoring status health metrics grafana prometheus alertmanager kibana elk logs log logging graylog zabbix nagios sentry jaeger tracing uptime stats statistics analytics matomo piwik
sso auth auth2 login signin signup register accounts account oauth oauth2 openid idp identity id iam ldap ad adfs keycloak okta cas saml secure security password passwords reset mfa 2fa otp
shop store market marketplace pay payment payments pg ipg bank banking wallet billing invoice invoices checkout cart order orders sales sale crm erp finance accounting
blog news press media static static1 static2 assets asset cdn cdn1 cdn2 cdn3 img img1 img2 images image pics photos video videos stream streaming live-stream tv radio podcast files file upload uploads download downloads dl share storage s3 minio bucket data content
docs doc documentation wiki kb help helpdesk support faq ticket tickets desk service services servicedesk feedback forum forums community academy learn learning lms school edu training
chat talk meet meeting conference webinar voip sip pbx call tel sms push notify notification notifications messenger bot bots
db db1 db2 database mysql mariadb postgres postgresql pg-admin pgadmin phpmyadmin pma sql mssql oracle mongo mongodb redis memcached elastic elasticsearch es search solr cache queue mq rabbitmq kafka zookeeper etcd consul vault clickhouse influx cassandra
backup backups bak old new v1 v2 v3 legacy archive archives mirror temp tmp cloud cloud1 host hosting server server1 server2 srv srv1 srv2 node node1 node2 vps vm dc dc1 dc2 infra ops devops sre it net network
hr jobs job career careers recruit jira confluence redmine trello slack mattermost rocket zoom teams sharepoint drive nextcloud owncloud calendar cal contacts webdav
report reports reporting bi tableau superset metabase survey forms form event events booking reserve track tracking map maps geo gis iot device devices sensor
en fa ar de fr ru tr us uk eu ir asia global intl
`)
