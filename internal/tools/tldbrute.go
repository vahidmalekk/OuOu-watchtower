package tools

import (
	_ "embed"
	"strings"
	"sync"
)

// TLD brute force looks for the project's domains under other endings: for example.com it asks
// whether example.net, example.org, example.co.uk and so on are registered. It has no program of
// its own: dnsx asks for the NS records of every candidate (DnsxLookupInvocation), because a
// registered domain is a delegated one, whatever it serves. Observed with dnsx v1.3.1:
//
//	dnsx -json -omit-raw -ns          (domains on stdin)
//	  -> {"host":"example.org","ns":["a.iana-servers.net","b.iana-servers.net"],"status_code":"NOERROR"}
//	  A name that is not registered produces no line.
//
// What it finds is added to the project as a root domain (see the discovery runner), which is why
// the tool is off unless a project ticks it.
var tldBruteDescriptor = Descriptor{
	ID:               "tld-bruteforce",
	Name:             "TLD brute force",
	Module:           ModuleSubdomainEnum,
	Description:      "Looks for this project's domains under other endings: for example.com it asks DNS whether example.net, example.org, example.co.uk and so on are registered. A domain it finds that uses the same name servers as a domain of this project is added to the project as a root domain automatically and is scanned like the domains you entered, with every tool ticked here, from the same scan on. Found domains on other name servers are listed in the step's result and not added, because a domain with the same name under another ending often belongs to someone else. Tick this only if you may scan what it adds, and put a domain that is not yours into the exclusions. Active: it sends DNS queries for names that may not exist.",
	Binary:           "dnsx",
	Intrusiveness:    DNS,
	OutputFormat:     "JSON Lines",
	PinnedVersion:    "1.3.1",
	License:          "MIT",
	Homepage:         "https://github.com/projectdiscovery/dnsx",
	Targets:          TargetsNames,
	DefaultEnabled:   false,
	DisableEffect:    "The project's domains are no longer looked for under other endings. Domains it added earlier stay targets of their project until you remove them there.",
	SharesConfigWith: "dnsx",
	Options: []Option{
		{Key: "all_endings", Label: "Try every ending", Help: "On: every top-level domain (about 1,460) and the second-level endings registries sell names under, such as co.uk and com.au (about 620). Off: only about 100 common ones. One DNS query is sent per ending and root domain name, at the rate set for dnsx.", Type: "bool", Default: true},
		{Key: "custom_endings", Label: "Your own endings", Help: "One ending per line, for example co or com.tr. They are tried in addition to the built-in ones.", Type: "list", Item: "label", Max: 2000, Default: []string{}},
		{Key: "same_owner_only", Label: "Add only domains on the project's own name servers", Help: "On: a found domain is added only when it shares at least one name server with a root domain the project already has, which is how domains of one owner usually look. The others are named in the step's result and not scanned. Off: every registered domain with the name is added, whoever owns it; parked domains and unrelated companies with the same name are then scanned too.", Type: "bool", Default: true},
		{Key: "max_new", Label: "Domains added per scan, at most", Help: "A short or common name is registered under hundreds of endings by other people. No more than this many found domains are added to a project in one scan; the rest are named in the step's result and are not scanned.", Type: "int", Min: 1, Max: 200, Default: 25},
	},
}

//go:embed tlds.txt
var tldData string

var (
	allEndingsOnce sync.Once
	allEndingsList []string
)

// allEndings is the embedded list: every top-level domain and the common second-level endings.
func allEndings() []string {
	allEndingsOnce.Do(func() {
		for _, l := range strings.Split(tldData, "\n") {
			l = strings.TrimSpace(l)
			if l != "" && !strings.HasPrefix(l, "#") {
				allEndingsList = append(allEndingsList, l)
			}
		}
	})
	return allEndingsList
}

// commonEndings is the short list tried when "every ending" is switched off.
var commonEndings = strings.Fields(`
com net org info biz io co ai app dev me xyz online site tech store shop cloud pro club top live digital finance exchange money pay
ir de uk fr nl es it ru tr ae in us ca au eu ch se no dk fi pl at be pt gr cz ro hu ua br mx ar cl jp cn kr sg hk tw id my th vn ph pk sa qa kw om iq af az am ge kz za ng eg il nz ie
co.uk org.uk com.au net.au co.ir com.tr com.br co.in co.jp co.kr com.cn com.sg com.hk com.tw co.id com.my co.th com.vn com.ph com.pk com.sa com.eg co.il co.nz co.za com.mx com.ar com.ua
`)

// TLDEndings returns the endings to try: the common ones, the whole built-in list unless that is
// switched off, and the operator's own, without duplicates. own is the tool's own configuration.
func TLDEndings(own Config) []string {
	seen := map[string]bool{}
	var out []string
	add := func(list []string) {
		for _, e := range list {
			if !seen[e] && labelRe.MatchString(e) {
				seen[e] = true
				out = append(out, e)
			}
		}
	}
	add(commonEndings)
	if all, set := own["all_endings"].(bool); !set || all {
		add(allEndings())
	}
	add(own.List("custom_endings"))
	return out
}
