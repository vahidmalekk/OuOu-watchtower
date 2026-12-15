package tools

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Two tools that find subdomains from the names already known. Both only propose names; what they
// propose counts only if it resolves (see the discovery runner).

// alterx (ProjectDiscovery, MIT) builds variations of known names: api -> api-v2, dev-api,
// api.staging. Checked against alterx v0.1.0:
//
//	alterx -l <file> -silent -duc -limit <n> [-en]
//
// prints one hostname per line, each under a domain of the input.
var alterxDescriptor = Descriptor{
	ID:             "alterx",
	Name:           "alterx",
	Module:         ModuleSubdomainEnum,
	Description:    "Finds subdomains by building variations of the names already found (api becomes api-v2, dev-api, api.staging, …) and checking in DNS which of them exist. Runs after the other subdomain sources, on what they found, and only when dnsx (DNS resolution) is on, because dnsx does the checking. Active: it sends DNS queries for names that may not exist.",
	Binary:         "alterx",
	Intrusiveness:  DNS,
	OutputFormat:   "Text, one name per line",
	PinnedVersion:  "0.1.0",
	License:        "MIT",
	Homepage:       "https://github.com/projectdiscovery/alterx",
	Targets:        TargetsNames,
	DefaultEnabled: true,
	DisableEffect:  "Subdomains that follow the naming pattern of known ones, but that no source lists, are no longer found by trying variations.",
	Options: []Option{
		{Key: "max_candidates", Label: "Variations to try per domain", Help: "alterx can build millions of variations; this many are tried per authorized domain and scan. Three DNS queries are sent per name, at the rate set for dnsx.", Type: "int", Min: 100, Max: 200000, Default: 5000},
		{Key: "max_input", Label: "Known names to build from", Help: "How many of a domain's known names are given to alterx. With more names it finds more patterns and takes longer.", Type: "int", Min: 10, Max: 5000, Default: 500},
		{Key: "enrich", Label: "Also use words taken from the known names", Help: "alterx adds the words it sees in the known names (pay, wallet, stg) to its own word list.", Type: "bool", Default: true},
	},
}

// The AI step has no program of its own: it asks the AI provider an administrator connected.
var aiSubdomainsDescriptor = Descriptor{
	ID:             "ai-subdomains",
	Name:           "AI subdomain guesses",
	Module:         ModuleSubdomainEnum,
	Description:    "Asks the connected AI model which further subdomains are likely, from the naming habits visible in the names already found, and checks in DNS which of them exist. Optional: it runs only when an AI provider is connected on the AI Providers page, and is left out of the scan otherwise. It sends known host names of the project to that provider. Needs dnsx (DNS resolution) to be on. Active: it sends DNS queries for names that may not exist.",
	Builtin:        true,
	Intrusiveness:  DNS,
	OutputFormat:   "Text, one name per line",
	PinnedVersion:  "built-in",
	License:        "Part of Watchtower (Apache-2.0); answers come from the AI provider you connect",
	Homepage:       "",
	Targets:        TargetsNames,
	DefaultEnabled: true,
	DisableEffect:  "No host names are sent to the AI provider during scans, and names only a model would think of are not tried.",
	Options: []Option{
		{Key: "max_candidates", Label: "Names to ask for per domain", Help: "How many names the model is asked to propose per authorized domain and scan. Each proposed name is checked in DNS.", Type: "int", Min: 20, Max: 1000, Default: 300},
		{Key: "max_known", Label: "Known names to show the model", Help: "How many of a domain's known names are sent to the AI provider as examples of its naming habits.", Type: "int", Min: 20, Max: 500, Default: 200},
	},
}

// alterxVersionRe matches alterx's version line, which spells "version" in lower case.
var alterxVersionRe = regexp.MustCompile(`(?i)Current Version:\s*v?([0-9][0-9A-Za-z.\-]*)`)

// AlterxInvocation builds the alterx command for a list of known hostnames.
func AlterxInvocation(binDir, dir string, hosts []string, cfg Config) (Invocation, error) {
	if len(hosts) == 0 {
		return Invocation{}, errors.New("no known names to build variations from")
	}
	list, err := hostList(hosts)
	if err != nil {
		return Invocation{}, errors.New("refusing to run alterx: input contains a value that is not a canonical hostname")
	}
	in := filepath.Join(dir, "known.txt")
	if err := os.WriteFile(in, []byte(list), 0o600); err != nil {
		return Invocation{}, err
	}
	limit := cfg.Int("max_candidates")
	if limit < 1 {
		limit = 5000
	}
	args := []string{"-l", in, "-silent", "-duc", "-limit", strconv.Itoa(limit)}
	if cfg.Bool("enrich") {
		args = append(args, "-en")
	}
	return Invocation{Path: binDir + "/alterx", Args: args, Dir: dir}, nil
}

// DnsxExistInvocation asks whether candidate names exist: dnsx prints a line for each one that has
// an A, AAAA or CNAME record and nothing for the rest.
func DnsxExistInvocation(binDir, dir string, hosts []string, cfg Config) (Invocation, error) {
	list, err := hostList(hosts)
	if err != nil {
		return Invocation{}, err
	}
	args := append(dnsxCommon(cfg), "-a", "-aaaa", "-cname")
	return Invocation{Path: binDir + "/dnsx", Args: args, Dir: dir, Stdin: strings.NewReader(list)}, nil
}

// IsSafeHost reports whether s is a canonical hostname that may be passed to a tool.
func IsSafeHost(s string) bool { return isSafeHost(s) }
