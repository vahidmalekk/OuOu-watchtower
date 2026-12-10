package tools

import (
	"encoding/xml"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Nmap identifies the services behind open ports that are not web servers and runs its check scripts
// on them. It is optional: Nmap is not part of Watchtower and has its own licence, so the worker
// image only contains it when it was built with WITH_NMAP=true (see deploy/docker/Dockerfile.worker).
//
// Adapter written against Nmap 7.99 (Alpine package) as observed on 2026-12-10, run as an
// unprivileged user against stand-in services (internal/tools/testdata/nmap-7.99.xml):
//
//	nmap -sT -Pn -n -sV --version-intensity 5 --script <list> --script-timeout 60s
//	     --host-timeout 5m --max-retries 2 -T4 -p 21,22,25 -oX - -iL <file>
//	  -> XML on standard output: <host><address addr=…/><ports><port portid=…><state state="open"/>
//	     <service name="smtp" product="Postfix smtpd" version=…/><script id="smtp-open-relay"
//	     output="Server is an open relay (16/16 tests)"/></port>…
//	-sT is an ordinary connection scan: no raw packets, no special privileges.
var nmapDescriptor = Descriptor{
	ID:             "nmap",
	Name:           "Nmap service scan",
	Module:         ModuleServiceScan,
	Description:    "On open ports where no web server answered, finds out what is really running (product and version) and runs Nmap's default check scripts plus a set of misconfiguration checks: open mail relay, anonymous FTP, databases and caches that answer without a password, and similar. Active: it talks to each service and, for some checks, tries to use it the way an attacker would (for example, asks a mail server to relay a test message).",
	Binary:         "nmap",
	AnyVersion:     true,
	Intrusiveness:  Vuln,
	OutputFormat:   "XML",
	PinnedVersion:  "7.99",
	License:        "Nmap Public Source License (not bundled with Watchtower; installed from the Alpine package only when the image is built with it)",
	Homepage:       "https://nmap.org",
	DefaultEnabled: true,
	DisableEffect:  "Open ports that are not web servers are again only labelled with the service that usually uses the port number, and nothing checks them for misconfigurations.",
	Options: []Option{
		{Key: "misconfig_checks", Label: "Run the misconfiguration checks", Help: "Besides Nmap's default scripts, run the checks for an open mail relay and for databases, caches and file services that answer without a login. Off: only the default scripts.", Type: "bool", Default: true},
		{Key: "max_hosts", Label: "Addresses per scan", Help: "Upper bound on the addresses examined in one scan.", Type: "int", Min: 1, Max: 2000, Default: 200},
		{Key: "host_minutes", Label: "Time per address (minutes)", Help: "Nmap gives up on an address after this long and reports what it has.", Type: "int", Min: 1, Max: 60, Default: 5},
		{Key: "max_minutes", Label: "Time limit (minutes)", Help: "The whole step stops after this long.", Type: "int", Min: 5, Max: 720, Default: 60},
	},
}

// The scripts run besides Nmap's "default" category when the misconfiguration checks are on. All of
// them only read what a service gives to anyone, or try the one thing that should be refused (relaying
// a message, logging in without a password); none guesses passwords, floods or exploits anything.
var nmapMisconfigScripts = []string{"smtp-open-relay", "redis-info", "mongodb-info", "mongodb-databases", "mysql-empty-password",
	"ms-sql-empty-password", "memcached-info", "rsync-list-modules", "ldap-rootdse", "smb2-security-mode", "telnet-encryption"}

// NmapInvocation examines the given ports on the given IPv4 addresses. Every address is asked about
// every listed port; closed ones cost a connection attempt and are not reported.
func NmapInvocation(binDir, dir string, addrs []string, ports []int, cfg Config) (Invocation, error) {
	if len(addrs) == 0 || len(ports) == 0 {
		return Invocation{}, errors.New("nothing to examine")
	}
	var list strings.Builder
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil || !ip.Is4() {
			return Invocation{}, errors.New("refusing to run nmap: a target is not an IPv4 address")
		}
		list.WriteString(ip.String())
		list.WriteByte('\n')
	}
	sorted := append([]int(nil), ports...)
	sort.Ints(sorted)
	ps := make([]string, 0, len(sorted))
	for i, p := range sorted {
		if p < 1 || p > 65535 {
			return Invocation{}, errors.New("refusing to run nmap: a port is out of range")
		}
		if i > 0 && sorted[i-1] == p {
			continue
		}
		ps = append(ps, strconv.Itoa(p))
	}
	file := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(file, []byte(list.String()), 0o600); err != nil {
		return Invocation{}, err
	}
	scripts := "default"
	if cfg.Bool("misconfig_checks") {
		scripts += "," + strings.Join(nmapMisconfigScripts, ",")
	}
	args := []string{"-sT", "-Pn", "-n", "-sV", "--version-intensity", "5", "--script", scripts, "--script-timeout", "60s",
		"--host-timeout", strconv.Itoa(max(1, cfg.Int("host_minutes"))) + "m", "--max-retries", "2", "-T4",
		"-p", strings.Join(ps, ","), "-oX", "-", "-iL", file}
	return Invocation{Path: binDir + "/nmap", Args: args, Dir: dir}, nil
}

// PortService is what Nmap found on one open port.
type NmapPort struct {
	IP      string       `json:"-"`
	Port    int          `json:"port"`
	Name    string       `json:"name"`    // the protocol spoken: ssh, smtp, redis, …
	Product string       `json:"product"` // the program, when recognised
	Version string       `json:"version"`
	Info    string       `json:"info"`
	TLS     bool         `json:"tls,omitempty"`
	Scripts []NmapScript `json:"scripts"`
}

// NmapScript is the output of one check script on a port.
type NmapScript struct {
	ID     string `json:"id"`
	Output string `json:"output"`
}

const (
	maxScriptOutput   = 4000
	maxScriptsPerPort = 30
)

// ParseNmapXML reads Nmap's XML report and returns the open ports with their service and script
// results. done lists the addresses Nmap finished; an address it gave up on (host timeout) is not
// listed and its ports are not returned.
func ParseNmapXML(data []byte) (ports []NmapPort, done []string, err error) {
	var doc struct {
		Hosts []struct {
			Addresses []struct {
				Addr string `xml:"addr,attr"`
				Type string `xml:"addrtype,attr"`
			} `xml:"address"`
			Timedout string `xml:"timedout,attr"`
			Ports    []struct {
				Protocol string `xml:"protocol,attr"`
				ID       int    `xml:"portid,attr"`
				State    struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
				Service struct {
					Name      string `xml:"name,attr"`
					Product   string `xml:"product,attr"`
					Version   string `xml:"version,attr"`
					ExtraInfo string `xml:"extrainfo,attr"`
					Tunnel    string `xml:"tunnel,attr"`
					Method    string `xml:"method,attr"`
				} `xml:"service"`
				Scripts []struct {
					ID     string `xml:"id,attr"`
					Output string `xml:"output,attr"`
				} `xml:"script"`
			} `xml:"ports>port"`
		} `xml:"host"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}
	clean := func(s string, n int) string {
		s = strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "?"))
		if len(s) > n {
			s = strings.ToValidUTF8(s[:n], "")
		}
		return s
	}
	for _, h := range doc.Hosts {
		ip := ""
		for _, a := range h.Addresses {
			if a.Type == "ipv4" {
				if p, err := netip.ParseAddr(a.Addr); err == nil {
					ip = p.String()
				}
			}
		}
		if ip == "" || h.Timedout == "true" {
			continue
		}
		done = append(done, ip)
		for _, p := range h.Ports {
			if p.Protocol != "tcp" || p.State.State != "open" || p.ID < 1 || p.ID > 65535 {
				continue
			}
			np := NmapPort{IP: ip, Port: p.ID, Product: clean(p.Service.Product, 120), Version: clean(p.Service.Version, 80),
				Info: clean(p.Service.ExtraInfo, 160), TLS: p.Service.Tunnel == "ssl", Scripts: []NmapScript{}}
			// A name taken from the port table alone ("method=table") is the same guess Watchtower
			// already makes from the port number: it is not an identification.
			if p.Service.Method == "probed" {
				np.Name = clean(strings.ToLower(p.Service.Name), 40)
			}
			for _, sc := range p.Scripts {
				if len(np.Scripts) >= maxScriptsPerPort || !templateRe.MatchString(sc.ID) {
					continue
				}
				if out := clean(sc.Output, maxScriptOutput); out != "" {
					np.Scripts = append(np.Scripts, NmapScript{ID: sc.ID, Output: out})
				}
			}
			ports = append(ports, np)
		}
	}
	return ports, done, nil
}

// NmapFinding is a misconfiguration that a script's output shows.
type NmapFinding struct {
	Script      string
	Name        string
	Severity    string
	Description string
	Evidence    string
}

type nmapRule struct {
	script, contains string
	name, severity   string
	description      string
}

// The script outputs that are findings. A rule matches on wording that the script only prints when
// the check succeeded; every script's full output is shown with the port either way, so a script
// whose wording is not listed here is still visible, just not raised as a finding.
var nmapRules = []nmapRule{
	{"smtp-open-relay", "Server is an open relay", "Open mail relay", "high",
		"The mail server accepts messages from anyone for delivery to other domains. Spammers use such servers to send mail in the owner's name, which gets the server's address blocklisted."},
	{"ftp-anon", "Anonymous FTP login allowed", "Anonymous FTP login", "medium",
		"The FTP server lets anyone log in without an account. Whatever it serves is public, and if uploads are allowed it can be used to store files."},
	{"redis-info", "Version:", "Redis answers without a password", "high",
		"The Redis server gave its details to an unauthenticated client. Anyone who can reach it can read and change its data, and on many setups run commands on the host."},
	{"mongodb-databases", "databases", "MongoDB lists its databases without a login", "high",
		"The MongoDB server listed its databases to an unauthenticated client: its data can be read by anyone who can reach it."},
	{"mysql-empty-password", "account has empty password", "MySQL account without a password", "critical",
		"A MySQL account can be used without a password."},
	{"ms-sql-empty-password", "Login Success", "Microsoft SQL Server account without a password", "critical",
		"A Microsoft SQL Server account can be used without a password."},
	{"memcached-info", "Process ID", "Memcached answers to anyone", "medium",
		"The Memcached server answers unauthenticated clients. Its cached data can be read and changed, and it can be abused to amplify denial-of-service attacks."},
	{"rsync-list-modules", "", "rsync lists its modules to anyone", "medium",
		"The rsync service lists the directories it shares without a login. Check that none of them can be read or written anonymously."},
	{"telnet-encryption", "does not support encryption", "Telnet without encryption", "medium",
		"The Telnet service does not encrypt the session: user names, passwords and everything typed travel in clear text."},
	{"vnc-info", "does not require authentication", "VNC without authentication", "high",
		"The VNC server gives access to the desktop without a password."},
}

// NmapFindings returns the findings a port's script outputs show.
func NmapFindings(p NmapPort) []NmapFinding {
	var out []NmapFinding
	for _, sc := range p.Scripts {
		for _, r := range nmapRules {
			if r.script != sc.ID || strings.Contains(sc.Output, "ERROR:") {
				continue
			}
			if r.contains != "" && !strings.Contains(sc.Output, r.contains) {
				continue
			}
			ev := sc.Output
			if len(ev) > 600 {
				ev = strings.ToValidUTF8(ev[:600], "") + " …"
			}
			out = append(out, NmapFinding{Script: sc.ID, Name: r.name, Severity: r.severity, Description: r.description, Evidence: ev})
		}
	}
	return out
}

// ServiceLabel is the short text for a port: "OpenSSH 8.9p1" or, when the program is unknown, the
// protocol ("smtp").
func (p NmapPort) ServiceLabel() string {
	if p.Product != "" {
		return strings.TrimSpace(p.Product + " " + p.Version)
	}
	return p.Name
}
