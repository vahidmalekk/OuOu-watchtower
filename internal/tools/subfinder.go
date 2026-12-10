package tools

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Adapter written against Subfinder v2.17.0 as observed on 2026-12-07:
//
//	subfinder -d <domain> -oJ -cs  ->  {"host":"a.example.com","input":"example.com","sources":["crtsh"]}
//	subfinder -ls -oJ              ->  {"name":"shodan","default":true,"recursive":false,"keyRequirement":"required"}
var subfinderDescriptor = Descriptor{
	ID:              "subfinder",
	Name:            "Subfinder",
	Module:          ModuleSubdomainEnum,
	Description:     "Passive subdomain discovery from certificate transparency logs, DNS datasets and search services. Sends nothing to the target itself.",
	Binary:          "subfinder",
	Intrusiveness:   Passive,
	SupportsAPIKeys: true,
	OutputFormat:    "JSON Lines",
	PinnedVersion:   "2.17.0",
	License:         "MIT",
	Homepage:        "https://github.com/projectdiscovery/subfinder",
	Targets:        TargetsNames,
	DefaultEnabled:  true,
	DisableEffect:   "Passive subdomain discovery stops. New subdomains are then only found by DNS brute force, if that tool is enabled.",
	Options: []Option{
		{Key: "all_sources", Label: "Use all sources", Help: "Also query sources that are slow or rate-limited. Slower, finds more.", Type: "bool", Default: false},
		{Key: "exclude_sources", Label: "Excluded sources", Help: "Source names that must not be queried.", Type: "list", Item: "source", Max: 60, Default: []string{}},
		{Key: "threads", Label: "Concurrency", Help: "Concurrent source requests.", Type: "int", Min: 1, Max: 50, Default: 10},
		{Key: "rate_limit", Label: "Rate limit (requests/second)", Help: "Global limit on outgoing requests. 0 uses each source's own default limit.", Type: "int", Min: 0, Max: 500, Default: 0},
		{Key: "source_timeout_seconds", Label: "Per-source timeout (seconds)", Help: "How long to wait for one source.", Type: "int", Min: 5, Max: 120, Default: 30},
		{Key: "max_time_minutes", Label: "Maximum run time (minutes)", Help: "Upper bound for one domain.", Type: "int", Min: 1, Max: 30, Default: 5},
	},
}

// SubfinderSource is one data source the installed Subfinder binary reports.
type SubfinderSource struct {
	Name           string `json:"name"`
	KeyRequirement string `json:"key_requirement"` // required | optional | none
	Default        bool   `json:"default"`
}

func subfinderSources(ctx context.Context, binDir string) []SubfinderSource {
	var out []SubfinderSource
	dir, err := os.MkdirTemp("", "wt-ls-")
	if err != nil {
		return out
	}
	defer os.RemoveAll(dir)
	Run(ctx, Invocation{Path: binDir + "/subfinder", Args: []string{"-ls", "-oJ", "-silent", "-duc", "-nc"}, Dir: dir}, 20*time.Second, func(line []byte) error {
		var s struct {
			Name           string `json:"name"`
			Default        bool   `json:"default"`
			KeyRequirement string `json:"keyRequirement"`
		}
		if json.Unmarshal(line, &s) == nil && sourceRe.MatchString(s.Name) {
			out = append(out, SubfinderSource{Name: s.Name, KeyRequirement: s.KeyRequirement, Default: s.Default})
		}
		return nil
	}, nil)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// SubfinderInvocation builds the argument vector for one domain. domain must be a canonical
// hostname; keys maps source name to API keys and is written to a 0600 file inside dir, never argv.
func SubfinderInvocation(binDir, dir, domain string, cfg Config, keys map[string][]string) (Invocation, error) {
	if !isSafeHost(domain) {
		return Invocation{}, errors.New("refusing to run subfinder: domain is not a canonical hostname")
	}
	pc := filepath.Join(dir, "provider-config.yaml")
	if err := os.WriteFile(pc, []byte(providerConfigYAML(keys)), 0o600); err != nil {
		return Invocation{}, err
	}
	args := []string{"-d", domain, "-oJ", "-cs", "-silent", "-duc", "-nc", "-pc", pc,
		"-t", strconv.Itoa(cfg.Int("threads")),
		"-timeout", strconv.Itoa(cfg.Int("source_timeout_seconds")),
		"-max-time", strconv.Itoa(cfg.Int("max_time_minutes"))}
	if cfg.Bool("all_sources") {
		args = append(args, "-all")
	}
	if n := cfg.Int("rate_limit"); n > 0 {
		args = append(args, "-rl", strconv.Itoa(n))
	}
	if ex := cfg.List("exclude_sources"); len(ex) > 0 {
		args = append(args, "-es", strings.Join(ex, ","))
	}
	return Invocation{Path: binDir + "/subfinder", Args: args, Dir: dir}, nil
}

// providerConfigYAML renders Subfinder's provider configuration. Keys are emitted as JSON strings,
// which are valid YAML double-quoted scalars, so no key content can break out of its value.
func providerConfigYAML(keys map[string][]string) string {
	names := make([]string, 0, len(keys))
	for n := range keys {
		if sourceRe.MatchString(n) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		if len(keys[n]) == 0 {
			continue
		}
		b.WriteString(n + ":\n")
		for _, k := range keys[n] {
			q, _ := json.Marshal(k)
			b.WriteString("  - " + string(q) + "\n")
		}
	}
	return b.String()
}

// ParseSubfinderLine converts one output line into a finding. ok is false for anything that is not
// a well-formed result; the caller counts those as rejected.
func ParseSubfinderLine(line []byte) (Finding, bool) {
	var r struct {
		Host    string   `json:"host"`
		Source  string   `json:"source"`
		Sources []string `json:"sources"`
	}
	if err := json.Unmarshal(line, &r); err != nil || r.Host == "" {
		return Finding{}, false
	}
	f := Finding{Host: r.Host}
	seen := map[string]bool{}
	for _, s := range append(r.Sources, r.Source) {
		s = strings.ToLower(strings.TrimSpace(s))
		if sourceRe.MatchString(s) && !seen[s] {
			seen[s] = true
			f.Providers = append(f.Providers, s)
		}
	}
	sort.Strings(f.Providers)
	return f, true
}

func isSafeHost(h string) bool {
	if h == "" || len(h) > 253 || h[0] == '-' || h[0] == '.' {
		return false
	}
	for _, c := range h {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
