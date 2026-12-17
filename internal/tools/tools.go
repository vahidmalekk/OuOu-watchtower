// Package tools is the Tool Registry: descriptors, configuration schemas, detection and the
// adapters that turn validated settings into argument arrays and parse tool output into findings.
//
// Adding a tool means adding one file with a Descriptor and its build/parse functions and one line
// in registry below. Nothing else in the code base refers to a specific tool.
package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Intrusiveness levels (ADR-0008).
const (
	Passive = 0 // third-party data only; no packets towards the target
	DNS     = 1 // ordinary DNS queries
	Probe   = 2 // connects to the hosts: HTTP requests and TCP port scans
	Vuln    = 3 // sends vulnerability checks to the hosts' web servers
)

const (
	ModuleSubdomainEnum = "subdomain-enum"
	ModuleDNSResolve    = "dns-resolve"
	ModulePortScan      = "port-scan"
	ModuleHTTPProbe     = "http-probe"
	ModuleVulnScan      = "vuln-scan"
	ModuleScreenshot    = "screenshot"
	ModuleVHost         = "vhost-scan"
	ModuleServiceScan   = "service-scan"
)

// Module describes a discovery module for the API and UI.
type Module struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Modules lists the discovery modules in execution order.
var Modules = []Module{
	{ModuleSubdomainEnum, "Subdomain enumeration", "Finds hostnames under the authorized domains."},
	{ModuleDNSResolve, "DNS resolution and monitoring", "Resolves discovered hostnames, collects DNS records, verifies that assets exist and detects changes."},
	{ModulePortScan, "Port scanning", "Finds open TCP ports on verified hostnames that are not behind a CDN or WAF. Runs only in projects that permit active probing."},
	{ModuleHTTPProbe, "HTTP probing and technology detection", "Checks which hostnames answer HTTP, with status, title, web server and recognised technologies. Runs only in projects that permit active probing."},
	{ModuleVHost, "Virtual host scanning", "Looks for sites that a web server serves under a name DNS does not point at it. Runs only in projects that permit active probing."},
	{ModuleScreenshot, "Web page screenshots", "Takes a picture of every web page that answers, for a quick look at what each host serves. Runs only in projects that permit active probing."},
	{ModuleServiceScan, "Service identification", "Finds out what runs on open ports that are not web servers and checks those services for misconfigurations. Runs only in projects that permit vulnerability checks."},
	{ModuleVulnScan, "Vulnerability checks", "Updates the Nuclei templates, then checks every in-scope hostname that answers HTTP for known vulnerabilities and misconfigurations. Runs only in projects that permit vulnerability checks."},
}

// Option is one configurable setting of a tool. The set of options is the tool's whole
// configuration surface: there is no free-form argument field.
type Option struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Help    string `json:"help"`
	Type    string `json:"type"` // int | bool | list
	Min     int    `json:"min,omitempty"`
	Max     int    `json:"max,omitempty"`
	Default any    `json:"default"`
	Item    string `json:"item,omitempty"` // for lists: resolver | source | port | cdnrange | severity | tag | templateid | label
	// Group gathers related options under a heading in the UI ("" = general).
	Group string   `json:"group,omitempty"`
	Enum  []string `json:"enum,omitempty"`
}

// Descriptor is the static description of a tool.
type Descriptor struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Module          string   `json:"module"`
	Description     string   `json:"description"`
	Binary          string   `json:"binary"`
	// Builtin marks a tool that Watchtower implements itself (no external binary to install).
	Builtin         bool     `json:"builtin,omitempty"`
	// AnyVersion marks a tool whose detected version is informational: no version is "the tested one".
	AnyVersion      bool     `json:"any_version,omitempty"`
	Intrusiveness   int      `json:"intrusiveness"`
	SupportsAPIKeys bool     `json:"supports_api_keys"`
	OutputFormat    string   `json:"output_format"`
	PinnedVersion   string   `json:"pinned_version"`
	License         string   `json:"license"`
	Homepage        string   `json:"homepage"`
	DefaultEnabled  bool     `json:"default_enabled"`
	DisableEffect   string   `json:"disable_effect"`
	Options         []Option `json:"options"`
	// SharesConfigWith names another tool whose settings this one also uses (same binary).
	SharesConfigWith string `json:"shares_config_with,omitempty"`
	// Targets says what kind of target the tool works on: "names" (it needs a domain), "addresses"
	// (it only applies to IP address and range targets) or "" (both).
	Targets string `json:"targets,omitempty"`
}

// Registry lists every tool Watchtower integrates, in display order.
func Registry() []Descriptor {
	return []Descriptor{subfinderDescriptor, crtshDescriptor, subdomainCenterDescriptor, waybackDescriptor, amassDescriptor, dnsxBruteDescriptor, alterxDescriptor, aiSubdomainsDescriptor, tldBruteDescriptor, dnsxDescriptor, dnsxPTRDescriptor, naabuDescriptor, httpxDescriptor, vhostDescriptor, screenshotDescriptor, nmapDescriptor, nucleiDescriptor}
}

// Lookup finds a descriptor by ID.
func Lookup(id string) (Descriptor, bool) {
	for _, d := range Registry() {
		if d.ID == id {
			return d, true
		}
	}
	return Descriptor{}, false
}

var (
	resolverRe = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?$|^\[[0-9a-fA-F:]+\](:\d{1,5})?$`)
	sourceRe   = regexp.MustCompile(`^[a-z0-9]{2,40}$`)
	portItemRe = regexp.MustCompile(`^\d{1,5}(-\d{1,5})?$`)
	severityRe = regexp.MustCompile(`^(info|low|medium|high|critical|unknown)$`)
	tagRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,49}$`)
	templateRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)
	// One to four DNS labels ("dev", "api.dev"): what a brute-force word may be.
	labelRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?){0,3}$`)
)

// Config is a validated tool configuration.
type Config map[string]any

func (c Config) Int(key string) int {
	switch v := c[key].(type) {
	case int:
		return v
	case float64:
		return int(v)
	}
	return 0
}

func (c Config) Bool(key string) bool { b, _ := c[key].(bool); return b }

func (c Config) List(key string) []string {
	switch v := c[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// Validate checks raw settings against the descriptor's schema and fills in defaults. Unknown keys,
// wrong types and out-of-range values are rejected; the result is safe to hand to an adapter.
func Validate(d Descriptor, raw map[string]any) (Config, map[string]string) {
	out := Config{}
	errs := map[string]string{}
	known := map[string]Option{}
	for _, o := range d.Options {
		known[o.Key] = o
		out[o.Key] = o.Default
	}
	for k, v := range raw {
		o, ok := known[k]
		if !ok {
			errs[k] = "Unknown setting."
			continue
		}
		switch o.Type {
		case "int":
			f, ok := v.(float64)
			n, isInt := v.(int)
			if isInt {
				f, ok = float64(n), true
			}
			if !ok || f != float64(int(f)) || int(f) < o.Min || int(f) > o.Max {
				errs[k] = fmt.Sprintf("Enter a whole number between %d and %d.", o.Min, o.Max)
				continue
			}
			out[k] = int(f)
		case "bool":
			b, ok := v.(bool)
			if !ok {
				errs[k] = "Must be on or off."
				continue
			}
			out[k] = b
		case "list":
			var items []string
			switch lv := v.(type) {
			case []string:
				items = lv
			case []any:
				for _, x := range lv {
					s, ok := x.(string)
					if !ok {
						errs[k] = "Every entry must be text."
					}
					items = append(items, s)
				}
			default:
				errs[k] = "Must be a list."
			}
			if errs[k] != "" {
				continue
			}
			clean := make([]string, 0, len(items))
			for _, s := range items {
				s = strings.TrimSpace(s)
				if s == "" {
					continue
				}
				re, what := sourceRe, "a source name (lower-case letters and digits)"
				if o.Item == "resolver" {
					re, what = resolverRe, "an IP address, optionally with :port"
				}
				if o.Item == "port" {
					re, what = portItemRe, "a port (1-65535) or a range such as 8000-8100"
				}
				switch o.Item {
				case "severity":
					s = strings.ToLower(s)
					re, what = severityRe, "a severity (info, low, medium, high, critical or unknown)"
				case "tag":
					s = strings.ToLower(s)
					re, what = tagRe, "a template tag (letters, digits, dot, dash, underscore)"
				case "label":
					s = strings.ToLower(strings.Trim(s, "."))
					re, what = labelRe, "a subdomain label such as dev or api.dev (letters, digits, dash, underscore)"
				case "templateid":
					re, what = templateRe, "a template ID (letters, digits, dot, dash, underscore)"
				}
				if o.Item == "cdnrange" {
					s = strings.ToLower(s)
					re, what = cdnRangeRe, "a provider name and an address range, written like mycdn=203.0.113.0/24"
				}
				if !re.MatchString(s) || (o.Item == "port" && !validPort(s)) || (o.Item == "cdnrange" && !validCDNRange(s)) {
					errs[k] = fmt.Sprintf("%q is not %s.", s, what)
					break
				}
				clean = append(clean, s)
			}
			if errs[k] != "" {
				continue
			}
			if len(clean) > o.Max && o.Max > 0 {
				errs[k] = fmt.Sprintf("At most %d entries.", o.Max)
				continue
			}
			sort.Strings(clean)
			out[k] = clean
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return out, nil
}

// ParseStored validates a configuration read from the database, falling back to defaults for
// anything that no longer validates (for example after a schema change).
func ParseStored(d Descriptor, stored []byte) Config {
	raw := map[string]any{}
	_ = json.Unmarshal(stored, &raw)
	if cfg, errs := Validate(d, raw); errs == nil {
		return cfg
	}
	for k := range raw {
		if cfg, errs := Validate(d, map[string]any{k: raw[k]}); errs != nil {
			delete(raw, k)
		} else {
			_ = cfg
		}
	}
	cfg, _ := Validate(d, raw)
	return cfg
}

// Installation is what a worker found when it looked for a tool.
type Installation struct {
	Installed bool
	Version   string
	Error     string
	Details   map[string]any
}

var versionRe = regexp.MustCompile(`(?:Current|Engine) Version:\s*v?([0-9][0-9A-Za-z.\-]*)`)

var nmapVersionRe = regexp.MustCompile(`Nmap version ([0-9][0-9A-Za-z.]*)`)

var bareVersionRe = regexp.MustCompile(`(?m)^v([0-9]+\.[0-9]+\.[0-9]+)\s*$`)

// Detect runs the tool's version command. binDir is where tool binaries live.
func Detect(ctx context.Context, d Descriptor, binDir string) Installation {
	if d.ID == screenshotDescriptor.ID {
		// Detected by the worker, which asks the screenshot service (see worker.detectTools).
		return Installation{Installed: false, Error: "No screenshot service is configured for this worker."}
	}
	if d.Builtin {
		return Installation{Installed: true, Version: d.PinnedVersion, Details: map[string]any{}}
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var out strings.Builder
	args, re := []string{"-version", "-duc"}, versionRe
	if d.ID == amassDescriptor.ID {
		args, re = []string{"-version"}, bareVersionRe // prints just "v4.2.0"
	}
	if d.ID == alterxDescriptor.ID {
		re = alterxVersionRe // "Current version: v0.1.0"
	}
	if d.ID == nmapDescriptor.ID {
		args, re = []string{"--version"}, nmapVersionRe // "Nmap version 7.99 ( https://nmap.org )"
	}
	res := Run(ctx, Invocation{Path: binDir + "/" + d.Binary, Args: args}, 20*time.Second, func(line []byte) error {
		out.Write(line)
		out.WriteByte('\n')
		return nil
	}, nil)
	text := out.String() + "\n" + res.Stderr
	m := re.FindStringSubmatch(text)
	if m == nil {
		msg := "version could not be determined"
		if res.Err != nil {
			msg = res.Err.Error()
		}
		return Installation{Installed: false, Error: msg}
	}
	inst := Installation{Installed: true, Version: m[1], Details: map[string]any{}}
	if d.ID == subfinderDescriptor.ID {
		inst.Details["sources"] = subfinderSources(ctx, binDir)
	}
	return inst
}

// MergeFindings combines two answers about the same hostname: the records of both, without
// duplicates. It is used when a name's own name servers answered only in part (an authoritative
// server does not follow an alias out of its zone) and a resolver supplied the rest.
func MergeFindings(a, b Finding) Finding {
	out := a
	out.Records = map[string][]string{}
	for _, f := range []Finding{a, b} {
		for typ, vals := range f.Records {
			for _, v := range vals {
				dup := false
				for _, have := range out.Records[typ] {
					dup = dup || strings.EqualFold(strings.TrimSuffix(have, "."), strings.TrimSuffix(v, "."))
				}
				if !dup {
					out.Records[typ] = append(out.Records[typ], v)
				}
			}
		}
	}
	if out.Host == "" {
		out.Host = b.Host
	}
	if out.Status == "" {
		out.Status = b.Status
	}
	if out.CDNName == "" {
		out.CDNName = b.CDNName
	}
	return out
}

// Finding is a tool-agnostic, not-yet-validated result emitted by an adapter.
type Finding struct {
	Host      string
	Providers []string
	Status    string // DNS status code, when applicable
	Records   map[string][]string
	// CDN/WAF classification (dnsx -cdn, httpx -cdn).
	CDNChecked bool
	CDNName    string
	// HTTP probing (httpx).
	URL        string
	// FinalURL is where redirects ended, when the probe followed any ("" otherwise).
	FinalURL   string
	StatusCode int
	Title      string
	Server     string
	Tech       []string
	Failed     bool
	// Port scanning (naabu).
	IP   string
	Port int
	// Vulnerability checks (nuclei).
	Vuln *VulnFinding
}
