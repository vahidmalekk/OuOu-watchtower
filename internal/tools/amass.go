package tools

import (
	"errors"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Adapter written against OWASP Amass v4.2.0 as observed on 2026-12-08:
//
//	amass -version                      ->  "v4.2.0" on the error stream
//	amass enum -passive -d <domain> -nocolor -timeout <minutes> -dir <dir>
//
// prints one relationship per line on stdout, not plain hostnames:
//
//	testphp.vulnweb.com (FQDN) --> a_record --> 44.228.249.3 (IPAddress)
//	vulnweb.com (FQDN) --> mx_record --> aspmx.l.google.com (FQDN)
//	44.224.0.0/11 (Netblock) --> contains --> 44.228.249.3 (IPAddress)
//	16509 (ASN) --> managed_by --> AMAZON-02 - Amazon.com, Inc. (RIROrganization)
//
// and "The enumeration has finished" (after an empty line) on the error stream. "-passive" is
// reported by the program as deprecated because it is the default; even so this version resolves
// the names it finds (the a_record lines), so the tool is classified as sending DNS queries, not as
// purely passive. It writes amass.sqlite, amass.log and amass.txt into -dir. One run against a
// small domain took about two minutes and peaked at 340 MiB of memory.
var amassDescriptor = Descriptor{
	ID:             "amass",
	Name:           "Amass",
	Module:         ModuleSubdomainEnum,
	Description:    "Subdomain discovery with OWASP Amass from its own collection of data sources (certificate logs, search services, DNS datasets). It also resolves the names it finds, so DNS queries about the domain are sent to public resolvers.",
	Binary:         "amass",
	Intrusiveness:  DNS,
	OutputFormat:   "Text (relationship lines)",
	PinnedVersion:  "4.2.0",
	License:        "Apache-2.0",
	Homepage:       "https://github.com/owasp-amass/amass",
	Targets:        TargetsNames,
	DefaultEnabled: true,
	DisableEffect:  "Names that only Amass's data sources know are no longer found. Subfinder and crt.sh keep running.",
	Options: []Option{
		{Key: "max_minutes", Label: "Maximum run time (minutes)", Help: "Amass stops collecting after this long and reports what it has. It rarely finishes sooner than two minutes.", Type: "int", Min: 1, Max: 60, Default: 10},
		{Key: "dns_qps", Label: "DNS queries per second", Help: "Upper bound on DNS queries over all resolvers. 0 uses Amass's own default.", Type: "int", Min: 0, Max: 2000, Default: 0},
	},
}

// AmassInvocation builds the argument vector for one domain. domain must be a canonical hostname.
func AmassInvocation(binDir, dir, domain string, cfg Config) (Invocation, error) {
	if !isSafeHost(domain) {
		return Invocation{}, errors.New("refusing to run amass: domain is not a canonical hostname")
	}
	minutes := cfg.Int("max_minutes")
	if minutes <= 0 {
		minutes = 10
	}
	args := []string{"enum", "-passive", "-d", domain, "-nocolor", "-timeout", strconv.Itoa(minutes), "-dir", filepath.Join(dir, "amass")}
	if n := cfg.Int("dns_qps"); n > 0 {
		args = append(args, "-dns-qps", strconv.Itoa(n))
	}
	// The Go runtime's soft memory limit keeps a long enumeration inside the worker's allowance.
	return Invocation{Path: binDir + "/amass", Args: args, Dir: dir, Env: []string{"GOMEMLIMIT=500MiB"}}, nil
}

var amassLineRe = regexp.MustCompile(`^(.+) \(([A-Za-z]+)\) --> ([a-z_]+) --> (.+) \(([A-Za-z]+)\)$`)

// ParseAmassLine returns the hostnames (entries of type FQDN) on one output line, lower-cased.
// ok is false for anything that is not a relationship line. The names are untrusted and include
// third-party hosts (mail and name servers); the caller keeps only those under its domain.
func ParseAmassLine(line []byte) (names []string, ok bool) {
	m := amassLineRe.FindStringSubmatch(strings.TrimSpace(string(line)))
	if m == nil {
		return nil, false
	}
	for _, side := range [][2]string{{m[1], m[2]}, {m[4], m[5]}} {
		if side[1] == "FQDN" {
			names = append(names, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(side[0]), ".")))
		}
	}
	return names, true
}
