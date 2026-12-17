package tools

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ScanTimeout is the time limit of a whole scan: the configured base, plus room for the port scan
// and the virtual host scan in projects that permit active probing, plus room for the vulnerability
// check in projects that permit it (those steps have their own, configurable limits).
func ScanTimeout(base time.Duration, maxIntrusiveness int32) time.Duration {
	switch {
	case int(maxIntrusiveness) >= Vuln:
		return base + 13*time.Hour + 30*time.Minute
	case int(maxIntrusiveness) >= Probe:
		return base + time.Hour
	}
	return base
}

// Adapter written against Nuclei v3.11.1 as observed on 2026-12-07:
//   nuclei -version            -> "[INF] Nuclei Engine Version: v3.11.1" (stderr)
//   nuclei -ut                 -> installs or updates the templates in $HOME/nuclei-templates and prints
//                                 "[INF] No new updates found for nuclei templates" when they are current.
//                                 It needs the update check, so -duc must NOT be given here.
//   nuclei -l <file> -jsonl -silent -duc -nc -ni -omit-raw -omit-template -pt http …
//     -> {"template-id":"nginx-version","info":{"name":"…","severity":"info","tags":[…],"description":"…",
//         "reference":[…]},"matcher-name":"…","type":"http","host":"10.213.78.90","port":"80",
//         "url":"http://10.213.78.90","matched-at":"http://10.213.78.90","extracted-results":["1.30.6"],…}
//   Exit code 0 with or without findings. Measured with all HTTP templates against one host on one
//   CPU: about 200 s, peak memory 300-500 MiB (it was killed in a 768 MiB container without GOMEMLIMIT).

var nucleiDescriptor = Descriptor{
	ID:             "nuclei",
	Name:           "Nuclei",
	Module:         ModuleVulnScan,
	Description:    "Checks the web servers of verified in-scope hostnames against the community Nuclei templates: known CVEs, exposed panels and files, default logins and misconfigurations. The templates are updated before every scan. Active and noisy: it sends thousands of requests to each host, and they will show up in the targets' logs and may trigger their defences.",
	Binary:         "nuclei",
	Intrusiveness:  Vuln,
	OutputFormat:   "JSON Lines",
	PinnedVersion:  "3.11.1",
	License:        "MIT",
	Homepage:       "https://github.com/projectdiscovery/nuclei",
	DefaultEnabled: true,
	DisableEffect:  "Hosts are no longer checked for vulnerabilities. Findings already recorded stay as they are and are neither confirmed nor resolved.",
	Options: append(append([]Option{}, NucleiPolicyOptions...), []Option{
		{Key: "check_third_party_hosted", Group: "Targets", Label: "Also check hosts that are aliases of third-party services", Help: "Off: a hostname that is a CNAME of a name outside the project's scope (a SaaS or hosting provider) is not checked, because the requests would land on somebody else's infrastructure. Hosts behind a recognised CDN or WAF are always checked: the application behind it is yours.", Type: "bool", Default: false},
		{Key: "update_before_scan", Group: "Template updates", Label: "Update the templates before every vulnerability check", Help: "Recommended. Off: checks use the installed templates; update them from the Nuclei templates page or let the automatic update do it.", Type: "bool", Default: true},
		{Key: "auto_update_hours", Group: "Template updates", Label: "Automatic update interval (hours)", Help: "The worker also updates the templates in the background this often, so the catalogue stays current between scans. 0 switches this off.", Type: "int", Min: 0, Max: 720, Default: 24},
		{Key: "rate_limit", Group: "Performance", Label: "Rate limit (requests/second)", Help: "Upper bound on requests sent per second, over all hosts.", Type: "int", Min: 1, Max: 500, Default: 100},
		{Key: "concurrency", Group: "Performance", Label: "Templates in parallel", Help: "How many templates run at the same time. Higher values need more memory.", Type: "int", Min: 1, Max: 50, Default: 20},
		{Key: "bulk_size", Group: "Performance", Label: "Hosts in parallel per template", Help: "How many hosts one template is run against at the same time.", Type: "int", Min: 1, Max: 100, Default: 25},
		{Key: "timeout_seconds", Group: "Performance", Label: "Timeout (seconds)", Help: "How long to wait for one response.", Type: "int", Min: 3, Max: 30, Default: 5},
		{Key: "retries", Group: "Performance", Label: "Retries", Help: "How often a failed request is repeated.", Type: "int", Min: 0, Max: 3, Default: 1},
		{Key: "max_minutes", Group: "Performance", Label: "Time limit (minutes)", Help: "The vulnerability check is stopped after this long. Findings made until then are kept; nothing is marked resolved by an incomplete check.", Type: "int", Min: 5, Max: 720, Default: 180},
	}...),
}

// NucleiPolicyOptions decide which templates run. They are the global defaults; a project may
// override any of them with its own policy.
var NucleiPolicyOptions = []Option{
	{Key: "severities", Group: "Template policy", Label: "Severities to run", Help: "Only templates of these severities run. Informational templates report facts rather than weaknesses and add many requests; they are off by default. One per line: info, low, medium, high, critical, unknown.", Type: "list", Item: "severity", Max: 6, Default: []string{"critical", "high", "low", "medium", "unknown"}},
	{Key: "include_tags", Group: "Template policy", Label: "Run only templates with these tags", Help: "Empty: no restriction. Examples: cve, exposure, misconfig, default-login, takeover, panel. One tag per line.", Type: "list", Item: "tag", Max: 50, Default: []string{}},
	{Key: "exclude_tags", Group: "Template policy", Label: "Never run templates with these tags", Help: "One tag per line.", Type: "list", Item: "tag", Max: 50, Default: []string{}},
	{Key: "exclude_templates", Group: "Template policy", Label: "Disabled templates", Help: "Template IDs that never run, one per line. The Nuclei templates page adds and removes entries here with its Disable and Enable buttons.", Type: "list", Item: "templateid", Max: 500, Default: []string{}},
	{Key: "allow_intrusive", Group: "Template policy", Label: "Allow disruptive templates (dos, fuzz, intrusive)", Help: "Off: templates tagged dos, fuzz or intrusive never run, whatever the lists above say. They can crash services, change data or flood a target. Switch this on only with explicit authorization for every project that runs vulnerability checks.", Type: "bool", Default: false},
}

// NucleiPolicyDescriptor validates a project's own policy (the same keys, nothing else).
var NucleiPolicyDescriptor = Descriptor{ID: "nuclei-policy", Options: NucleiPolicyOptions}

// DisruptiveTags are excluded unless the policy explicitly allows them.
var DisruptiveTags = []string{"dos", "fuzz", "intrusive"}

// NucleiPolicy is the resolved template selection of one check.
type NucleiPolicy struct {
	Severities  []string
	IncludeTags []string
	ExcludeTags []string // including the disruptive tags unless allowed
	ExcludeIDs  []string
}

// ResolveNucleiPolicy merges a project's policy (may be nil) over the global settings.
func ResolveNucleiPolicy(global Config, project map[string]any) NucleiPolicy {
	eff := Config{}
	for _, o := range NucleiPolicyOptions {
		eff[o.Key] = global[o.Key]
	}
	if len(project) > 0 {
		if pc, errs := Validate(NucleiPolicyDescriptor, project); errs == nil {
			for k := range project {
				if k != "allow_intrusive" { // disruptive templates are a global, administrator-only decision
					eff[k] = pc[k]
				}
			}
		}
	}
	p := NucleiPolicy{Severities: eff.List("severities"), IncludeTags: eff.List("include_tags"), ExcludeIDs: eff.List("exclude_templates")}
	seen := map[string]bool{}
	add := func(tags []string) {
		for _, t := range tags {
			if !seen[t] {
				seen[t] = true
				p.ExcludeTags = append(p.ExcludeTags, t)
			}
		}
	}
	add(eff.List("exclude_tags"))
	if !eff.Bool("allow_intrusive") {
		add(DisruptiveTags)
	}
	sort.Strings(p.ExcludeTags)
	if p.Severities == nil {
		p.Severities = []string{}
	}
	if p.IncludeTags == nil {
		p.IncludeTags = []string{}
	}
	if p.ExcludeIDs == nil {
		p.ExcludeIDs = []string{}
	}
	return p
}

// nucleiMemoryLimit is a soft limit for Nuclei's Go heap, so that it collects garbage instead of
// growing into the container's memory limit.
const nucleiMemoryLimit = "GOMEMLIMIT=900MiB"

// NucleiTemplatesDir is where Nuclei keeps its templates below the persistent home directory.
func NucleiTemplatesDir(home string) string { return filepath.Join(home, "nuclei-templates") }

// NucleiTemplatesVersion reads the installed template version from Nuclei's own bookkeeping; ""
// when no templates are installed.
func NucleiTemplatesVersion(home string) string {
	if _, err := os.Stat(NucleiTemplatesDir(home)); err != nil {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(home, ".config", "nuclei", ".templates-config.json"))
	if err != nil {
		return "unknown"
	}
	var c struct {
		Version string `json:"nuclei-templates-version"`
	}
	if json.Unmarshal(raw, &c) != nil || c.Version == "" || len(c.Version) > 30 {
		return "unknown"
	}
	return c.Version
}

// NucleiTemplatesUsable reports whether home holds an installed, versioned template set. A
// directory without Nuclei's version record is an interrupted or incomplete installation.
func NucleiTemplatesUsable(home string) bool {
	v := NucleiTemplatesVersion(home)
	return v != "" && v != "unknown"
}

// NucleiUpdateInvocation installs or updates the templates in home.
func NucleiUpdateInvocation(binDir, dir, home string) (Invocation, error) {
	if home == "" {
		return Invocation{}, errors.New("no persistent tool data directory is configured (worker.tool_data_dir)")
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return Invocation{}, errors.New("the tool data directory is not writable: " + err.Error())
	}
	return Invocation{Path: binDir + "/nuclei", Args: []string{"-ut", "-nc"}, Dir: dir, Home: home, Env: []string{nucleiMemoryLimit}}, nil
}

// NucleiTarget validates a web address reported by the HTTP probe and reduces it to
// scheme://host[:port]. ok is false for anything else.
func NucleiTarget(raw string) (target, host string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || !isSafeHost(u.Hostname()) {
		return "", "", false
	}
	if p := u.Port(); p != "" && (!validPort(p) || strings.Contains(p, "-")) {
		return "", "", false
	}
	return u.Scheme + "://" + u.Host, strings.ToLower(u.Hostname()), true
}

// NucleiInvocation checks the given web addresses (as returned by NucleiTarget) with the templates
// the policy selects.
//
// Nuclei must not reach an internal address (-lna, unless allowInternal) nor an address the project
// excluded (-eh), whatever a name resolves to when it asks. Both are enforced by Nuclei itself
// (options of v3.11.1, see its -h).
func NucleiInvocation(binDir, dir, home string, targets []string, cfg Config, pol NucleiPolicy, resolvers []string, allowInternal bool, excluded []string) (Invocation, error) {
	if _, err := denyList(excluded, true); err != nil {
		return Invocation{}, errors.New("refusing to run nuclei: " + err.Error())
	}
	for _, t := range targets {
		if clean, _, ok := NucleiTarget(t); !ok || clean != t {
			return Invocation{}, errors.New("refusing to run nuclei: a target is not a plain web address")
		}
	}
	if len(pol.Severities) == 0 {
		return Invocation{}, errors.New("the template policy selects no severity, so no template would run")
	}
	for _, v := range pol.Severities {
		if !severityRe.MatchString(v) {
			return Invocation{}, errors.New("refusing to run nuclei: invalid severity in the template policy")
		}
	}
	for _, v := range append(append([]string{}, pol.IncludeTags...), pol.ExcludeTags...) {
		if !tagRe.MatchString(v) {
			return Invocation{}, errors.New("refusing to run nuclei: invalid tag in the template policy")
		}
	}
	for _, v := range pol.ExcludeIDs {
		if !templateRe.MatchString(v) {
			return Invocation{}, errors.New("refusing to run nuclei: invalid template ID in the template policy")
		}
	}
	file := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(file, []byte(strings.Join(targets, "\n")+"\n"), 0o600); err != nil {
		return Invocation{}, err
	}
	// -duc: templates are updated in their own step. -ni: no out-of-band interaction server (a third
	// party). -pt http: web checks only (no code, headless, file or network templates). -stats -sj:
	// progress as JSON lines on the error stream.
	args := []string{"-l", file, "-jsonl", "-silent", "-duc", "-nc", "-ni", "-omit-raw", "-omit-template", "-pt", "http",
		"-stats", "-sj", "-si", "5",
		"-s", strings.Join(pol.Severities, ","),
		"-retries", strconv.Itoa(cfg.Int("retries")),
		"-rl", strconv.Itoa(cfg.Int("rate_limit")),
		"-c", strconv.Itoa(cfg.Int("concurrency")),
		"-bs", strconv.Itoa(cfg.Int("bulk_size")),
		"-timeout", strconv.Itoa(cfg.Int("timeout_seconds"))}
	if !allowInternal {
		args = append(args, "-lna")
	}
	if len(excluded) > 0 {
		args = append(args, "-eh", strings.Join(excluded, ","))
	}
	if len(pol.IncludeTags) > 0 {
		args = append(args, "-tags", strings.Join(pol.IncludeTags, ","))
	}
	if len(pol.ExcludeTags) > 0 {
		args = append(args, "-etags", strings.Join(pol.ExcludeTags, ","))
	}
	if len(pol.ExcludeIDs) > 0 {
		ef := filepath.Join(dir, "exclude-ids.txt")
		if err := os.WriteFile(ef, []byte(strings.Join(pol.ExcludeIDs, "\n")+"\n"), 0o600); err != nil {
			return Invocation{}, err
		}
		args = append(args, "-eid", ef)
	}
	if len(resolvers) > 0 {
		for _, r := range resolvers {
			if !resolverRe.MatchString(r) {
				return Invocation{}, errors.New("refusing to run nuclei: a resolver is not an IP address")
			}
		}
		rf := filepath.Join(dir, "resolvers.txt")
		if err := os.WriteFile(rf, []byte(strings.Join(resolvers, "\n")+"\n"), 0o600); err != nil {
			return Invocation{}, err
		}
		args = append(args, "-r", rf)
	}
	return Invocation{Path: binDir + "/nuclei", Args: args, Dir: dir, Home: home, Env: []string{nucleiMemoryLimit}}, nil
}

// NucleiStats is one progress line of a running check (-stats -sj).
type NucleiStats struct {
	Percent  int
	Requests int
	Total    int
	Matched  int
	Errors   int
}

// ParseNucleiStats reads a statistics line from Nuclei's error stream. The numbers arrive as
// strings or numbers depending on the field, so both are accepted.
func ParseNucleiStats(line []byte) (NucleiStats, bool) {
	i := bytes.IndexByte(line, '{')
	if i < 0 {
		return NucleiStats{}, false
	}
	raw := map[string]any{}
	if json.Unmarshal(line[i:], &raw) != nil {
		return NucleiStats{}, false
	}
	if _, ok := raw["percent"]; !ok {
		return NucleiStats{}, false
	}
	num := func(k string) int {
		switch v := raw[k].(type) {
		case float64:
			return int(v)
		case string:
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
		return 0
	}
	st := NucleiStats{Percent: num("percent"), Requests: num("requests"), Total: num("total"), Matched: num("matched"), Errors: num("errors")}
	if st.Percent < 0 || st.Percent > 100 {
		return NucleiStats{}, false
	}
	return st, true
}

// VulnFinding is one Nuclei result.
type VulnFinding struct {
	TemplateID  string
	Name        string
	Severity    string
	Description string
	Tags        []string
	References  []string
	Matcher     string
	MatchedAt   string
	Extracted   []string
}

func capList(in []string, n, each int) []string {
	out := make([]string, 0, min(len(in), n))
	for _, s := range in {
		// These values come from the scanned host (extracted results) or from a template.
		s = CleanText(s, each)
		if s == "" || len(out) >= n {
			continue
		}
		out = append(out, s)
	}
	return out
}

// ParseNucleiLine converts one Nuclei JSON line. Host is the hostname the finding belongs to.
func ParseNucleiLine(line []byte) (Finding, bool) {
	var r struct {
		TemplateID string `json:"template-id"`
		Info       struct {
			Name        string   `json:"name"`
			Severity    string   `json:"severity"`
			Description string   `json:"description"`
			Tags        []string `json:"tags"`
			Reference   []string `json:"reference"`
		} `json:"info"`
		Matcher   string   `json:"matcher-name"`
		Host      string   `json:"host"`
		URL       string   `json:"url"`
		MatchedAt string   `json:"matched-at"`
		Extracted []string `json:"extracted-results"`
	}
	if err := json.Unmarshal(line, &r); err != nil || r.TemplateID == "" || len(r.TemplateID) > 200 {
		return Finding{}, false
	}
	host := ""
	for _, cand := range []string{r.URL, r.MatchedAt, r.Host} {
		if cand == "" {
			continue
		}
		if !strings.Contains(cand, "://") {
			cand = "http://" + cand
		}
		if u, err := url.Parse(cand); err == nil && isSafeHost(strings.ToLower(u.Hostname())) {
			host = strings.ToLower(u.Hostname())
			break
		}
	}
	if host == "" {
		return Finding{}, false
	}
	sev := strings.ToLower(r.Info.Severity)
	switch sev {
	case "info", "low", "medium", "high", "critical":
	default:
		sev = "info" // "unknown" and anything unexpected
	}
	matched := r.MatchedAt
	if matched == "" {
		matched = r.URL
	}
	if matched == "" {
		matched = host
	}
	name := strings.TrimSpace(r.Info.Name)
	if name == "" {
		name = r.TemplateID
	}
	return Finding{Host: host, Vuln: &VulnFinding{TemplateID: r.TemplateID, Name: name, Severity: sev,
		Description: strings.TrimSpace(r.Info.Description), Tags: capList(r.Info.Tags, 30, 60), References: capList(r.Info.Reference, 10, 300),
		Matcher: r.Matcher, MatchedAt: matched, Extracted: capList(r.Extracted, 10, 200)}}, true
}
