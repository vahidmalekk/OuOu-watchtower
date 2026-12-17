package tools

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestValidateConfig(t *testing.T) {
	cfg, errs := Validate(subfinderDescriptor, map[string]any{"threads": float64(5), "all_sources": true, "exclude_sources": []any{"github", " crtsh "}})
	if errs != nil {
		t.Fatalf("valid config rejected: %v", errs)
	}
	if cfg.Int("threads") != 5 || !cfg.Bool("all_sources") || strings.Join(cfg.List("exclude_sources"), ",") != "crtsh,github" {
		t.Fatalf("unexpected config: %v", cfg)
	}
	if cfg.Int("max_time_minutes") != 5 {
		t.Error("defaults must be filled in")
	}
	bad := []map[string]any{
		{"threads": float64(0)},
		{"threads": float64(9999)},
		{"threads": "10"},
		{"threads": 2.5},
		{"extra_args": "-o /etc/passwd"},  // no free-form arguments exist
		{"exclude_sources": []any{"-oJ"}}, // argument injection
		{"exclude_sources": []any{"a,b"}},
		{"exclude_sources": "github"},
		{"all_sources": "yes"},
	}
	for _, raw := range bad {
		if _, errs := Validate(subfinderDescriptor, raw); errs == nil {
			t.Errorf("config %v should be rejected", raw)
		}
	}
	for _, r := range []string{"8.8.8.8", "8.8.8.8:53", "[2001:4860:4860::8888]:53"} {
		if _, errs := Validate(dnsxDescriptor, map[string]any{"resolvers": []any{r}}); errs != nil {
			t.Errorf("resolver %q rejected: %v", r, errs)
		}
	}
	for _, r := range []string{"dns.google", "8.8.8.8; rm -rf /", "-r", "8.8.8.8 -o x", "$(id)"} {
		if _, errs := Validate(dnsxDescriptor, map[string]any{"resolvers": []any{r}}); errs == nil {
			t.Errorf("resolver %q accepted", r)
		}
	}
}

func TestParseStoredFallsBackToDefaults(t *testing.T) {
	cfg := ParseStored(dnsxDescriptor, []byte(`{"threads": 7, "gone_option": 1, "retries": 99}`))
	if cfg.Int("threads") != 7 || cfg.Int("retries") != 2 {
		t.Fatalf("got %v", cfg)
	}
	if ParseStored(dnsxDescriptor, []byte(`not json`)).Int("threads") != 25 {
		t.Error("garbage must yield defaults")
	}
}

func TestSubfinderInvocationKeepsSecretsOutOfArgv(t *testing.T) {
	dir := t.TempDir()
	cfg, _ := Validate(subfinderDescriptor, map[string]any{"all_sources": true, "rate_limit": float64(20), "exclude_sources": []any{"github"}})
	keys := map[string][]string{"shodan": {"SHODAN-SECRET-KEY"}, "censys": {"id:secret\"\n  injected: true"}, "BAD NAME": {"x"}}
	inv, err := SubfinderInvocation("/usr/local/bin", dir, "example.com", cfg, keys)
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(inv.Args, " ")
	if strings.Contains(argv, "SHODAN-SECRET-KEY") || strings.Contains(argv, "id:secret") {
		t.Fatal("API key present in the argument vector")
	}
	for _, want := range []string{"-d example.com", "-oJ", "-cs", "-all", "-rl 20", "-es github", "-pc " + filepath.Join(dir, "provider-config.yaml")} {
		if !strings.Contains(argv, want) {
			t.Errorf("argv %q lacks %q", argv, want)
		}
	}
	st, err := os.Stat(filepath.Join(dir, "provider-config.yaml"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("provider config must be mode 0600: %v %v", st, err)
	}
	yaml, _ := os.ReadFile(filepath.Join(dir, "provider-config.yaml"))
	want := "censys:\n  - \"id:secret\\\"\\n  injected: true\"\nshodan:\n  - \"SHODAN-SECRET-KEY\"\n"
	if string(yaml) != want {
		t.Errorf("provider config:\n%s\nwant:\n%s", yaml, want)
	}
	for _, d := range []string{"-oJ", "example.com -o /tmp/x", "exa mple.com", "", "Example.com", "a.com;id", "$(id).com"} {
		if _, err := SubfinderInvocation("/usr/local/bin", dir, d, cfg, nil); err == nil {
			t.Errorf("domain %q must be refused", d)
		}
	}
}

func TestDnsxInvocations(t *testing.T) {
	dir := t.TempDir()
	cfg, _ := Validate(dnsxDescriptor, map[string]any{"resolvers": []any{"192.0.2.53"}, "rate_limit": float64(0)})
	inv, err := DnsxRecordsInvocation("/b", dir, []string{"a.example.com", "b.example.com"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(inv.Args, " ")
	if !strings.Contains(argv, "-json -omit-raw") || !strings.Contains(argv, "-r 192.0.2.53") || strings.Contains(argv, "-rl") ||
		!strings.Contains(argv, "-a -aaaa -cname -mx -ns -txt -cdn") || strings.Contains(argv, "example.com") {
		t.Errorf("records argv: %s", argv)
	}
	if _, err := DnsxRecordsInvocation("/b", dir, []string{"ok.example.com", "-r 1.1.1.1"}, cfg); err == nil {
		t.Error("unsafe host accepted on stdin")
	}
	nx, _ := DnsxNXDomainInvocation("/b", dir, []string{"a.example.com"}, cfg)
	if !strings.Contains(strings.Join(nx.Args, " "), "-rcode nxdomain") {
		t.Error("nxdomain pass lacks -rcode nxdomain")
	}
	br, err := DnsxBruteInvocation("/b", dir, "example.com", cfg, []string{"www", "api.dev", "_dmarc"})
	if err != nil || !strings.Contains(strings.Join(br.Args, " "), "-d example.com -w "+filepath.Join(dir, "wordlist.txt")) {
		t.Errorf("brute argv: %v %v", br.Args, err)
	}
	if wl, _ := os.ReadFile(filepath.Join(dir, "wordlist.txt")); string(wl) != "www\napi.dev\n_dmarc\n" {
		t.Errorf("word list file: %q", wl)
	}
	if _, err := DnsxBruteInvocation("/b", dir, "example.com", cfg, nil); err == nil {
		t.Error("an empty word list must not start the program")
	}
	for _, bad := range []string{"-r 1.1.1.1", "a b", "a/b", "A", "x..y", ".x", "a;id", strings.Repeat("a", 64)} {
		if _, err := DnsxBruteInvocation("/b", dir, "example.com", cfg, []string{"www", bad}); err == nil {
			t.Errorf("word %q must be refused", bad)
		}
	}
	if len(Wordlist) < 500 {
		t.Errorf("wordlist unexpectedly short: %d", len(Wordlist))
	}
	seen := map[string]bool{}
	for _, w := range Wordlist {
		if !labelRe.MatchString(w) {
			t.Errorf("wordlist entry %q is not a valid label", w)
		}
		if seen[w] {
			t.Errorf("wordlist entry %q is listed twice", w)
		}
		seen[w] = true
	}

	// The brute-force tool's own settings: built-in list on by default, plus the operator's words.
	def, errs := Validate(dnsxBruteDescriptor, map[string]any{})
	if errs != nil || len(BruteWords(def)) != len(Wordlist) {
		t.Errorf("defaults: %v %d", errs, len(BruteWords(def)))
	}
	own, errs := Validate(dnsxBruteDescriptor, map[string]any{"custom_words": []any{" Dev-EU ", "www", "api.dev.", "", "internal_x"}})
	if errs != nil {
		t.Fatal(errs)
	}
	words := BruteWords(own)
	if len(words) != len(Wordlist)+3 || words[len(words)-1] != "internal_x" { // "www" is already built in
		t.Errorf("combined list: %d words, tail %v", len(words), words[len(words)-3:])
	}
	only, _ := Validate(dnsxBruteDescriptor, map[string]any{"use_builtin": false, "custom_words": []any{"zeta", "alpha9"}})
	if got := strings.Join(BruteWords(only), ","); got != "alpha9,zeta" {
		t.Errorf("own list only: %s", got)
	}
	none, _ := Validate(dnsxBruteDescriptor, map[string]any{"use_builtin": false})
	if len(BruteWords(none)) != 0 {
		t.Error("both lists off must give no words")
	}
	for _, bad := range []string{"a b", "-x", "x-", "http://a", "a,b", "über", "*.dev", "a/b", strings.Repeat("a", 64)} {
		if _, errs := Validate(dnsxBruteDescriptor, map[string]any{"custom_words": []any{bad}}); errs == nil {
			t.Errorf("custom word %q must be rejected", bad)
		}
	}
	tooMany := make([]any, MaxCustomWords+1)
	for i := range tooMany {
		tooMany[i] = "w" + strconv.Itoa(i)
	}
	if _, errs := Validate(dnsxBruteDescriptor, map[string]any{"custom_words": tooMany}); errs == nil {
		t.Error("a word list over the limit must be rejected")
	}
}

// Lines below were captured from the real binaries (see comments in the adapters).
func TestParseRealToolOutput(t *testing.T) {
	f, ok := ParseSubfinderLine([]byte(`{"host":"sub243.example.com","input":"example.com","sources":["anubis","crtsh"]}`))
	if !ok || f.Host != "sub243.example.com" || strings.Join(f.Providers, ",") != "anubis,crtsh" {
		t.Errorf("subfinder: %+v %v", f, ok)
	}
	f, ok = ParseSubfinderLine([]byte(`{"host":"x.example.com","source":"CRTSH","sources":["<script>alert(1)</script>"]}`))
	if !ok || strings.Join(f.Providers, ",") != "crtsh" {
		t.Errorf("hostile source names must be dropped: %+v", f)
	}
	d, ok := ParseDnsxLine([]byte(`{"host":"dev.acme-lab.test","ttl":30,"resolver":["172.22.0.2:53"],"a":["192.0.2.10"],"aaaa":["2001:db8::10"],"cname":["www.acme-lab.test"],"status_code":"NOERROR","timestamp":"2026-12-07T11:10:49.444544129Z"}`))
	if !ok || d.Status != "NOERROR" || d.Records["A"][0] != "192.0.2.10" || d.Records["CNAME"][0] != "www.acme-lab.test" || len(d.Records["MX"]) != 0 {
		t.Errorf("dnsx: %+v %v", d, ok)
	}
	n, ok := ParseDnsxLine([]byte(`{"host":"nope.acme-lab.test","resolver":["172.22.0.2:53"],"status_code":"NXDOMAIN","status_code_raw":3}`))
	if !ok || n.Status != "NXDOMAIN" || len(n.Records) != 0 {
		t.Errorf("dnsx nxdomain: %+v %v", n, ok)
	}
	for _, junk := range []string{"", "not json", `{"nohost":1}`, `[1,2]`, `{"host":""}`, "[WRN] 1 domains failed to resolve", `{"host":`} {
		if _, ok := ParseSubfinderLine([]byte(junk)); ok {
			t.Errorf("subfinder parser accepted %q", junk)
		}
		if _, ok := ParseDnsxLine([]byte(junk)); ok {
			t.Errorf("dnsx parser accepted %q", junk)
		}
	}
}

// The execution engine is exercised with ordinary system binaries standing in for tools.
func TestRunStreamsLimitsAndKills(t *testing.T) {
	dir := t.TempDir()
	var lines []string
	res := Run(context.Background(), Invocation{Path: "/bin/sh", Args: []string{"-c", `printf 'one\n\n two \n'; echo "HOME=$HOME" ; echo "secret-token-123" >&2; exit 3`}, Dir: dir},
		5*time.Second, func(l []byte) error { lines = append(lines, string(l)); return nil },
		func(s string) string { return strings.ReplaceAll(s, "secret-token-123", "[REDACTED]") })
	if strings.Join(lines, "|") != "one|two|HOME="+dir {
		t.Errorf("lines: %q", lines)
	}
	if res.ExitCode != 3 || res.Err == nil || res.TimedOut || res.Cancelled {
		t.Errorf("result: %+v", res)
	}
	if strings.Contains(res.Stderr, "secret-token-123") || !strings.Contains(res.Stderr, "[REDACTED]") {
		t.Errorf("stderr not redacted: %q", res.Stderr)
	}

	// The environment is not inherited.
	t.Setenv("WATCHTOWER_LEAK_CHECK", "leaked")
	var env []string
	Run(context.Background(), Invocation{Path: "/usr/bin/env", Dir: dir}, 5*time.Second, func(l []byte) error { env = append(env, string(l)); return nil }, nil)
	if strings.Contains(strings.Join(env, "\n"), "WATCHTOWER_LEAK_CHECK") {
		t.Error("parent environment leaked into the tool")
	}

	// Timeout kills the whole process group, including grandchildren.
	marker := filepath.Join(dir, "survivor")
	start := time.Now()
	res = Run(context.Background(), Invocation{Path: "/bin/sh", Args: []string{"-c", "(sleep 3; touch " + marker + ") & sleep 30"}, Dir: dir}, 300*time.Millisecond, nil, nil)
	if !res.TimedOut || time.Since(start) > 8*time.Second {
		t.Errorf("timeout not enforced: %+v after %v", res, time.Since(start))
	}
	time.Sleep(3500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Error("a grandchild process survived the timeout")
	}

	// Cancellation is reported as such.
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	res = Run(ctx, Invocation{Path: "/bin/sh", Args: []string{"-c", "sleep 30"}, Dir: dir}, time.Minute, nil, nil)
	if !res.Cancelled || res.TimedOut {
		t.Errorf("cancellation: %+v", res)
	}

	// Oversized lines are dropped and counted; they do not exhaust memory or stop the run.
	res = Run(context.Background(), Invocation{Path: "/bin/sh", Args: []string{"-c", "head -c 600000 /dev/zero | tr '\\0' 'x'; echo; echo fine"}, Dir: dir}, 10*time.Second,
		func(l []byte) error {
			if string(l) != "fine" {
				t.Errorf("unexpected line of %d bytes", len(l))
			}
			return nil
		}, nil)
	if res.Oversized != 1 || res.Lines != 1 {
		t.Errorf("oversized handling: %+v", res)
	}

	// A missing binary is an error, not a panic.
	res = Run(context.Background(), Invocation{Path: "/nonexistent/tool", Dir: dir}, time.Second, nil, nil)
	if res.Err == nil {
		t.Error("missing binary must be reported")
	}
}

func TestProbeAdapters(t *testing.T) {
	dir := t.TempDir()
	hcfg, errs := Validate(httpxDescriptor, map[string]any{"extra_ports": []any{"8443"}, "follow_redirects": true})
	if errs != nil {
		t.Fatal(errs)
	}
	inv, err := HttpxInvocation("/b", dir, []string{"web.example.com", "web.example.com:8080"}, hcfg, []string{"192.0.2.53"}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(inv.Args, " ")
	for _, want := range []string{"-json", "-sc", "-title", "-server", "-td", "-cdn", "-probe", "-fr", "-rl 50", "-r 192.0.2.53", "-l " + filepath.Join(dir, "targets.txt")} {
		if !strings.Contains(argv, want) {
			t.Errorf("httpx argv %q lacks %q", argv, want)
		}
	}
	if strings.Contains(argv, "example.com") {
		t.Error("targets must be passed in a file, not as arguments")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "targets.txt")); string(b) != "web.example.com\nweb.example.com:8080\n" {
		t.Errorf("targets file: %q", b)
	}
	for _, bad := range [][]string{{"-o /tmp/x"}, {"web.example.com:99999"}, {"web.example.com:80;id"}, {"http://web.example.com"}, {"web.example.com:1-9"}} {
		if _, err := HttpxInvocation("/b", dir, bad, hcfg, nil, false, nil); err == nil {
			t.Errorf("httpx target %q accepted", bad)
		}
		if _, err := NaabuInvocation("/b", dir, bad, Config{}); err == nil {
			t.Errorf("naabu target %q accepted", bad)
		}
	}
	if _, err := HttpxInvocation("/b", dir, []string{"web.example.com"}, hcfg, []string{"8.8.8.8 -o x"}, false, nil); err == nil {
		t.Error("unsafe resolver accepted")
	}
	if _, err := NaabuInvocation("/b", dir, []string{"web.example.com"}, Config{}); err == nil {
		t.Error("naabu must only be given IP addresses")
	}
	ncfg, _ := Validate(naabuDescriptor, map[string]any{})
	n, _ := NaabuInvocation("/b", dir, []string{"203.0.113.9", "2001:db8::9"}, ncfg)
	// The default is the 1000 most common ports.
	if a := strings.Join(n.Args, " ") + " "; !strings.Contains(a, "-s c") || !strings.Contains(a, "-ec") || !strings.Contains(a, "-tp 1000 ") || !strings.Contains(a, "-rate 300") || !strings.Contains(a, "-timeout 1000ms") {
		t.Errorf("naabu default argv: %s", a)
	}
	ncfg, _ = Validate(naabuDescriptor, map[string]any{"top_1000": false})
	n, _ = NaabuInvocation("/b", dir, []string{"203.0.113.9"}, ncfg)
	if a := strings.Join(n.Args, " ") + " "; !strings.Contains(a, "-tp 100 ") || strings.Contains(a, "-tp 1000") {
		t.Errorf("top_1000 switched off must scan the 100 most common ports: %s", a)
	}
	ncfg, errs = Validate(naabuDescriptor, map[string]any{"ports": []any{"22", "8000-8100", "443"}})
	if errs != nil {
		t.Fatal(errs)
	}
	n, _ = NaabuInvocation("/b", dir, []string{"203.0.113.9"}, ncfg)
	if !strings.Contains(strings.Join(n.Args, " "), "-p 22,443,8000-8100") {
		t.Errorf("custom ports: %v", n.Args)
	}
	for _, p := range []string{"0", "70000", "80,443", "80;id", "-p", "100-50", "http"} {
		if _, errs := Validate(naabuDescriptor, map[string]any{"ports": []any{p}}); errs == nil {
			t.Errorf("port %q accepted", p)
		}
	}

	// Lines captured from the real binaries in the lab.
	h, ok := ParseHttpxLine([]byte(`{"timestamp":"2026-12-07T14:04:17Z","port":"8080","url":"http://10.213.78.90:8080","input":"web.probe-lab.test:8080","title":"Probe Lab Shop","scheme":"http","webserver":"nginx/1.30.6","host_ip":"10.213.78.90","tech":["MySQL","Nginx:1.30.6","PHP:8.3.1","WordPress:6.5"],"status_code":200,"failed":false}`))
	if !ok || h.Host != "web.probe-lab.test" || h.StatusCode != 200 || h.Failed || h.Title != "Probe Lab Shop" || h.Server != "nginx/1.30.6" || len(h.Tech) != 4 || h.CDNName != "" {
		t.Errorf("httpx line: %+v %v", h, ok)
	}
	d, ok := ParseHttpxLine([]byte(`{"url":"http://10.213.78.99","input":"dead.probe-lab.test","error":"no route to host","status_code":0,"failed":true}`))
	if !ok || !d.Failed || d.Host != "dead.probe-lab.test" {
		t.Errorf("httpx failed line: %+v %v", d, ok)
	}
	c, _ := ParseHttpxLine([]byte(`{"input":"www.example.com","url":"https://www.example.com","status_code":403,"cdn":true,"cdn_name":"Cloudflare","cdn_type":"waf"}`))
	if c.CDNName != "cloudflare" || c.Failed {
		t.Errorf("httpx cdn line: %+v", c)
	}
	p, ok := ParseNaabuLine([]byte(`{"host":"web.probe-lab.test","ip":"10.213.78.90","timestamp":"2026-12-07T14:06:08Z","port":8080,"protocol":"tcp","tls":false}`))
	if !ok || p.Host != "web.probe-lab.test" || p.Port != 8080 || p.IP != "10.213.78.90" {
		t.Errorf("naabu line: %+v %v", p, ok)
	}
	x, _ := ParseDnsxLine([]byte(`{"host":"www.example.com","a":["104.16.1.1"],"cdn":true,"cdn-name":"cloudflare","status_code":"NOERROR"}`))
	if x.CDNName != "cloudflare" {
		t.Errorf("dnsx cdn: %+v", x)
	}
	for _, junk := range []string{"", "x", `{"port":0}`, `{"port":80}`, `{"host":"a","port":99999}`} {
		if _, ok := ParseNaabuLine([]byte(junk)); ok {
			t.Errorf("naabu parser accepted %q", junk)
		}
	}
	got := Services([]string{"Nginx:1.30.6", "PHP:8.3.1", "WordPress:6.5"}, "nginx/1.30.6", []int32{80, 5432, 31337})
	if strings.Join(got, ",") != "http,nginx,php,postgresql,wordpress" {
		t.Errorf("Services = %v", got)
	}
}

func TestExtraCDNRanges(t *testing.T) {
	// Two addresses a real ArvanCloud customer resolved to on 2026-12-07 are in ArvanCloud's published 185.143.232.0/22.
	for _, ip := range []string{"185.143.233.65", "185.143.234.65", "185.215.235.255", "::ffff:94.101.182.5", "193.24.119.7"} {
		if got := MatchCDN([]string{ip}, nil); got != "arvancloud" {
			t.Errorf("MatchCDN(%s) = %q; want arvancloud", ip, got)
		}
	}
	for _, ip := range []string{"185.143.236.1", "8.8.8.8", "193.24.119.8", "not-an-ip", ""} {
		if got := MatchCDN([]string{ip}, nil); got != "" {
			t.Errorf("MatchCDN(%s) = %q; want no match", ip, got)
		}
	}
	if got := MatchCDN([]string{"203.0.113.9", "198.51.100.1"}, []string{"mycdn=198.51.100.0/24"}); got != "mycdn" {
		t.Errorf("custom range: %q", got)
	}
	if got := MatchCDN([]string{"185.143.233.65"}, []string{"renamed=185.143.232.0/22"}); got != "renamed" {
		t.Errorf("a custom entry must take precedence over the built-in list: %q", got)
	}
	if BuiltinCDNProviders()["arvancloud"] != 14 {
		t.Errorf("built-in ArvanCloud ranges: %d, want the 14 published ones", BuiltinCDNProviders()["arvancloud"])
	}
	cfg, errs := Validate(dnsxDescriptor, map[string]any{"extra_cdn_ranges": []any{"MyCDN=203.0.113.0/24", "v6cdn=2001:db8::/32"}})
	if errs != nil || strings.Join(cfg.List("extra_cdn_ranges"), ",") != "mycdn=203.0.113.0/24,v6cdn=2001:db8::/32" {
		t.Errorf("valid ranges rejected or not normalised: %v %v", cfg, errs)
	}
	for _, bad := range []string{"203.0.113.0/24", "mycdn=203.0.113.0", "mycdn=999.1.1.1/24", "my cdn=203.0.113.0/24", "x=203.0.113.0/24", "mycdn=203.0.113.0/24; id", "mycdn=203.0.113.0/99"} {
		if _, errs := Validate(dnsxDescriptor, map[string]any{"extra_cdn_ranges": []any{bad}}); errs == nil {
			t.Errorf("range %q accepted", bad)
		}
	}
}

func TestNucleiPolicyAndStats(t *testing.T) {
	d, _ := Lookup("nuclei")
	cfg, errs := Validate(d, map[string]any{})
	if errs != nil {
		t.Fatal(errs)
	}
	pol := ResolveNucleiPolicy(cfg, nil)
	if strings.Join(pol.Severities, ",") != "critical,high,low,medium,unknown" || strings.Join(pol.ExcludeTags, ",") != "dos,fuzz,intrusive" || len(pol.IncludeTags) != 0 {
		t.Errorf("default policy: %+v", pol)
	}
	// allowing disruptive templates is global only
	if p2 := ResolveNucleiPolicy(cfg, map[string]any{"allow_intrusive": true, "severities": []any{"high"}}); strings.Join(p2.ExcludeTags, ",") != "dos,fuzz,intrusive" || strings.Join(p2.Severities, ",") != "high" {
		t.Errorf("project policy: %+v", p2)
	}
	cfg2, _ := Validate(d, map[string]any{"allow_intrusive": true})
	if p3 := ResolveNucleiPolicy(cfg2, nil); len(p3.ExcludeTags) != 0 {
		t.Errorf("globally allowed: %+v", p3)
	}
	for _, bad := range []map[string]any{{"severities": []any{"catastrophic"}}, {"exclude_tags": []any{"-t /etc"}}, {"exclude_templates": []any{"a b"}}, {"include_tags": []any{"x,y"}}} {
		if _, errs := Validate(d, bad); errs == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	dir := t.TempDir()
	if _, err := NucleiInvocation("/bin", dir, dir, []string{"http://a.example.com"}, cfg, NucleiPolicy{Severities: []string{"high"}, ExcludeTags: []string{"x;rm"}}, nil, false, nil); err == nil {
		t.Error("an invalid tag must stop the invocation")
	}
	if _, err := NucleiInvocation("/bin", dir, dir, []string{"http://a.example.com"}, cfg, NucleiPolicy{}, nil, false, nil); err == nil {
		t.Error("a policy without severities must stop the invocation")
	}
	for _, line := range []string{`{"duration":"0:00:05","errors":"3","hosts":"1","matched":"2","percent":"41","requests":"1300","rps":"250","startedAt":"2026-12-07T19:00:00Z","templates":"7000","total":"3170"}`,
		`{"duration":"0:00:05","errors":3,"matched":2,"percent":41,"requests":1300,"total":3170}`} {
		st, ok := ParseNucleiStats([]byte(line))
		if !ok || st.Percent != 41 || st.Requests != 1300 || st.Total != 3170 || st.Matched != 2 {
			t.Errorf("stats %s -> %+v %v", line, st, ok)
		}
	}
	if _, ok := ParseNucleiStats([]byte("[WRN] something")); ok {
		t.Error("a warning is not a statistics line")
	}
}

func TestParseTemplate(t *testing.T) {
	raw := []byte("id: CVE-2021-41773\n\ninfo:\n  name: Apache 2.4.49 - Path Traversal\n  author: daffainfo,666asd\n  severity: Critical\n  description: |\n    A flaw was found.\n  reference:\n    - https://example.org/a\n  metadata:\n    verified: true\n  tags: cve,cve2021,lfi,rce,apache,KEV\n\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n")
	ti, ok := ParseTemplate("http/cves/2021/CVE-2021-41773.yaml", raw)
	if !ok || ti.ID != "CVE-2021-41773" || ti.Severity != "critical" || ti.Protocol != "http" || ti.Category != "cves" || !ti.Verified ||
		strings.Join(ti.Tags, ",") != "cve,cve2021,lfi,rce,apache,kev" || strings.Join(ti.Authors, ",") != "daffainfo,666asd" || len(ti.References) != 1 {
		t.Errorf("template: %+v %v", ti, ok)
	}
	if z, ok := ParseTemplate("http/x/z.yaml", []byte("id: z\ninfo:\n  name: \"a\\0b\"\n  description: \"x\\0\"\n  tags: \"t\\0ag\"\nhttp:\n  - method: GET\n")); !ok || strings.ContainsRune(z.Name+z.Description+strings.Join(z.Tags, ""), 0) || z.Name != "ab" {
		t.Errorf("NUL bytes must be removed: %q %q %v %v", z.Name, z.Description, z.Tags, ok)
	}
	if _, ok := ParseTemplate("x/y.yaml", []byte("not: [valid")); ok {
		t.Error("invalid YAML accepted")
	}
	if _, ok := ParseTemplate("x/y.yaml", []byte("info:\n  name: no id\n")); ok {
		t.Error("a template without an id accepted")
	}
	if n, ok := ParseTemplate("dns/x.yaml", []byte("id: x\ninfo:\n  name: n\n  tags:\n    - a\n    - b\ndns:\n  - name: q\n")); !ok || n.Protocol != "dns" || n.Severity != "unknown" || len(n.Tags) != 2 {
		t.Errorf("list tags / dns: %+v", n)
	}
}

// nameServer is a UDP DNS server for AnswersForZone: it answers the SOA question for zone, with the
// "authoritative answer" flag as given, and refuses everything else.
func nameServer(t *testing.T, zone string, authoritative bool) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			out := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RCode: dnsmessage.RCodeRefused}, Questions: []dnsmessage.Question{q}}
			if q.Name.String() == zone+"." && q.Type == dnsmessage.TypeSOA {
				out.Header.RCode, out.Header.Authoritative = dnsmessage.RCodeSuccess, authoritative
				out.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns1.example.com."), MBox: dnsmessage.MustNewName("hostmaster.example.com."), Serial: 7},
				}}
			}
			if packed, err := out.Pack(); err == nil {
				_, _ = conn.WriteTo(packed, from)
			}
		}
	}()
	return conn.LocalAddr().String()
}

func TestAnswersForZone(t *testing.T) {
	ctx := context.Background()
	own := nameServer(t, "example.com", true)
	if !AnswersForZone(ctx, own, "example.com", 2*time.Second) {
		t.Error("the zone's own name server was not accepted")
	}
	if AnswersForZone(ctx, own, "other.example", 2*time.Second) {
		t.Error("a server that refuses the zone was accepted")
	}
	// A resolver knows the answer too, but it is not the zone's own server.
	if AnswersForZone(ctx, nameServer(t, "example.com", false), "example.com", 2*time.Second) {
		t.Error("an answer without the authoritative flag was accepted")
	}
	// Nothing listens here.
	dead, _ := net.ListenPacket("udp", "127.0.0.1:0")
	addr := dead.LocalAddr().String()
	dead.Close()
	start := time.Now()
	if AnswersForZone(ctx, addr, "example.com", time.Second) || time.Since(start) > 5*time.Second {
		t.Error("a dead server was accepted, or took too long to give up on")
	}
	if AnswersForZone(ctx, own, "not a zone", time.Second) {
		t.Error("an invalid zone name was accepted")
	}
}

func TestOwnNameServerHelpers(t *testing.T) {
	cfg, _ := Validate(dnsxDescriptor, map[string]any{"resolvers": []any{"9.9.9.9"}})
	if !cfg.Bool("authoritative") {
		t.Error("asking the domains' own name servers must be on by default")
	}
	// Only addresses reach the command line; with none left the configuration is untouched.
	own := WithResolvers(cfg, []string{"203.0.113.53", "203.0.113.54:5353", "ns1.example.com", "1.1.1.1 -o /tmp/x"})
	if got := strings.Join(own.List("resolvers"), ","); got != "203.0.113.53,203.0.113.54:5353" {
		t.Errorf("resolvers = %q", got)
	}
	if got := strings.Join(cfg.List("resolvers"), ","); got != "9.9.9.9" {
		t.Errorf("the original configuration was changed: %q", got)
	}
	if got := strings.Join(WithResolvers(cfg, []string{"bad"}).List("resolvers"), ","); got != "9.9.9.9" {
		t.Errorf("with no usable server the configured resolvers stay: %q", got)
	}
	dir := t.TempDir()
	inv, err := DnsxLookupInvocation("/b", dir, []string{"example.com"}, own, "ns")
	if a := strings.Join(inv.Args, " "); err != nil || !strings.HasSuffix(a, " -ns") || !strings.Contains(a, "-r 203.0.113.53,203.0.113.54:5353") {
		t.Errorf("ns lookup: %v %s", err, a)
	}
	if _, err := DnsxLookupInvocation("/b", dir, []string{"example.com"}, own, "txt -o x"); err == nil {
		t.Error("an unsupported record type was accepted")
	}
	if _, err := DnsxLookupInvocation("/b", dir, []string{"exa mple.com"}, own, "a"); err == nil {
		t.Error("an unsafe hostname was accepted")
	}

	// A name server's partial answer and a resolver's answer for the same name are combined.
	m := MergeFindings(
		Finding{Host: "shop.example.com", Status: "NOERROR", Records: map[string][]string{"CNAME": {"shops.provider.example"}}},
		Finding{Host: "shop.example.com", Records: map[string][]string{"CNAME": {"Shops.Provider.Example."}, "A": {"198.51.100.7"}}, CDNName: "provider"})
	if strings.Join(m.Records["CNAME"], ",") != "shops.provider.example" || strings.Join(m.Records["A"], ",") != "198.51.100.7" || m.CDNName != "provider" || m.Status != "NOERROR" {
		t.Errorf("merged: %+v", m)
	}
}

func TestVHostDescriptor(t *testing.T) {
	d, ok := Lookup("vhost")
	if !ok || !d.Builtin || d.Intrusiveness != Probe || !d.DefaultEnabled || d.Module != ModuleVHost {
		t.Fatalf("descriptor: %+v", d)
	}
	cfg, errs := Validate(d, map[string]any{})
	if errs != nil || !cfg.Bool("use_wordlist") || cfg.Int("max_addresses") != 40 || cfg.Int("rate_limit") != 40 || cfg.Int("max_minutes") != 20 {
		t.Errorf("defaults: %v %v", cfg, errs)
	}
	if _, errs := Validate(d, map[string]any{"rate_limit": float64(100000)}); errs == nil {
		t.Error("an unbounded request rate was accepted")
	}
	if inst := Detect(context.Background(), d, "/nonexistent"); !inst.Installed {
		t.Errorf("a built-in tool needs no program: %+v", inst)
	}
	// A project that permits probing gets room for the port scan and this step.
	if ScanTimeout(30*time.Minute, Probe) != 90*time.Minute || ScanTimeout(30*time.Minute, DNS) != 30*time.Minute || ScanTimeout(30*time.Minute, Vuln) <= 13*time.Hour {
		t.Error("scan time limits")
	}
}

func TestHttpxFollowsRedirectsButNeverIntoInternalAddresses(t *testing.T) {
	dir := t.TempDir()
	def, _ := Validate(httpxDescriptor, map[string]any{})
	if !def.Bool("follow_redirects") {
		t.Fatal("following redirects must be on by default")
	}
	inv, err := HttpxInvocation("/b", dir, []string{"web.example.com"}, def, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(inv.Args, " ")
	if !strings.Contains(argv, "-fr -maxr 5 -deny ") {
		t.Fatalf("argv: %s", argv)
	}
	for _, r := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"} {
		if !strings.Contains(argv, r) {
			t.Errorf("the deny list lacks %s: %s", r, argv)
		}
	}
	// A deployment that scans its own internal network has no deny list.
	inv, _ = HttpxInvocation("/b", dir, []string{"web.example.com"}, def, nil, true, nil)
	if a := strings.Join(inv.Args, " "); !strings.Contains(a, "-fr") || strings.Contains(a, "-deny") {
		t.Errorf("internal probing allowed: %s", a)
	}
	// Switched off: the redirect itself is reported. The deny list stays: a name can resolve to a
	// denied address when httpx asks, redirect or not (changed on 17 December 2026; this test used
	// to expect no deny list here).
	off, _ := Validate(httpxDescriptor, map[string]any{"follow_redirects": false})
	inv, _ = HttpxInvocation("/b", dir, []string{"web.example.com"}, off, nil, false, nil)
	if a := strings.Join(inv.Args, " "); strings.Contains(a, "-fr") || !strings.Contains(a, "-deny ") {
		t.Errorf("following switched off: %s", a)
	}

	// Lines as httpx v1.13.1 printed them: a followed redirect, and one that was not followed.
	f, ok := ParseHttpxLine([]byte(`{"url":"http://app.example.com","input":"app.example.com","final_url":"http://app.example.com/login","title":"Login","status_code":401,"chain_status_codes":[302,401],"failed":false}`))
	if !ok || f.StatusCode != 401 || f.URL != "http://app.example.com" || f.FinalURL != "http://app.example.com/login" || f.Title != "Login" {
		t.Errorf("followed redirect: %+v", f)
	}
	f, _ = ParseHttpxLine([]byte(`{"url":"http://app.example.com","input":"app.example.com","location":"http://10.0.0.5/admin","status_code":302,"failed":false}`))
	if f.StatusCode != 302 || f.FinalURL != "" {
		t.Errorf("redirect that was not followed: %+v", f)
	}
	f, _ = ParseHttpxLine([]byte(`{"url":"http://a.example.com","input":"a.example.com","final_url":"javascript:alert(1)","status_code":200,"failed":false}`))
	if f.FinalURL != "" {
		t.Errorf("a final address that is not a web address was kept: %q", f.FinalURL)
	}
}

func TestReverseLookupAdapter(t *testing.T) {
	d, ok := Lookup("dnsx-ptr")
	if !ok || d.Targets != TargetsAddresses || d.Intrusiveness != DNS || d.SharesConfigWith != "dnsx" || !d.DefaultEnabled {
		t.Fatalf("descriptor: %+v", d)
	}
	cfg, _ := Validate(dnsxDescriptor, map[string]any{"resolvers": []any{"9.9.9.9"}})
	inv, err := DnsxPTRInvocation("/b", t.TempDir(), []string{"203.0.113.50", "198.51.100.2"}, cfg)
	if err != nil || !strings.HasSuffix(strings.Join(inv.Args, " "), " -ptr") || !strings.Contains(strings.Join(inv.Args, " "), "-r 9.9.9.9") {
		t.Fatalf("invocation: %v %v", err, inv.Args)
	}
	for _, bad := range [][]string{{"example.com"}, {"2001:db8::1"}, {"203.0.113.50 -o /tmp/x"}, {"203.0.113.0/24"}} {
		if _, err := DnsxPTRInvocation("/b", t.TempDir(), bad, cfg); err == nil {
			t.Errorf("%v accepted as a reverse lookup target", bad)
		}
	}
	// As dnsx v1.3.1 printed it.
	f, ok := ParseDnsxLine([]byte(`{"host":"8.8.8.8","ttl":664,"resolver":["8.8.8.8:53"],"ptr":["dns.google"],"status_code":"NOERROR"}`))
	if !ok || f.Host != "8.8.8.8" || strings.Join(f.Records["PTR"], ",") != "dns.google" {
		t.Errorf("parsed: %+v", f)
	}
	// Tools that need a domain say so, so that a project of addresses is not offered them.
	for _, id := range []string{"subfinder", "crtsh", "wayback", "amass", "dnsx-bruteforce", "dnsx", "vhost"} {
		if d, _ := Lookup(id); d.Targets != TargetsNames {
			t.Errorf("%s: targets %q, want names", id, d.Targets)
		}
	}
	for _, id := range []string{"naabu", "httpx", "screenshot", "nuclei"} {
		if d, _ := Lookup(id); d.Targets != "" {
			t.Errorf("%s works on names and addresses alike: targets %q", id, d.Targets)
		}
	}
}

func TestPlainHTTPOn443IsATarget(t *testing.T) {
	dir := t.TempDir()
	cfg, _ := Validate(httpxDescriptor, map[string]any{})
	inv, err := HttpxInvocation("/b", dir, []string{"203.0.113.50", "203.0.113.50:8080", PlainHTTPTarget("203.0.113.50", 443), PlainHTTPTarget("web.example.com", 443)}, cfg, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(" "+strings.Join(inv.Args, " ")+" ", " -nfs ") {
		t.Errorf("the scheme of a target must be kept (-nfs): %v", inv.Args)
	}
	written, _ := os.ReadFile(filepath.Join(dir, "targets.txt"))
	if got := string(written); got != "203.0.113.50\n203.0.113.50:8080\nhttp://203.0.113.50:443\nhttp://web.example.com:443\n" {
		t.Errorf("targets file:\n%s", got)
	}
	for _, bad := range []string{"http://web.example.com", "http://web.example.com:0", "http://web.example.com:443/admin", "https://web.example.com:443", "http://web example.com:443", "http://-o:443", "ftp://web.example.com:21"} {
		if _, err := HttpxInvocation("/b", dir, []string{bad}, cfg, nil, false, nil); err == nil {
			t.Errorf("%q accepted as a probe target", bad)
		}
	}
	// As httpx v1.13.1 printed it for a plain-HTTP server on port 443.
	f, ok := ParseHttpxLine([]byte(`{"input":"http://203.0.113.50:443","url":"http://203.0.113.50:443","status_code":200,"title":"Directory listing for /","failed":false}`))
	if !ok || f.Host != "203.0.113.50" || f.URL != "http://203.0.113.50:443" || f.StatusCode != 200 || f.Failed {
		t.Errorf("parsed: %+v", f)
	}
}

func TestNmapAdapter(t *testing.T) {
	d, ok := Lookup("nmap")
	if !ok || d.Intrusiveness != Vuln || d.Module != ModuleServiceScan || !d.AnyVersion {
		t.Fatalf("descriptor: %+v", d)
	}
	cfg, _ := Validate(d, map[string]any{})
	dir := t.TempDir()
	inv, err := NmapInvocation("/b", dir, []string{"203.0.113.50", "198.51.100.2"}, []int{25, 22, 25, 6379}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(inv.Args, " ")
	for _, want := range []string{"-sT ", "-Pn", " -n ", "-sV", "--script default,smtp-open-relay,", "--host-timeout 5m", "-p 22,25,6379 ", "-oX -", "-iL " + filepath.Join(dir, "targets.txt")} {
		if !strings.Contains(argv+" ", want) {
			t.Errorf("argv lacks %q: %s", want, argv)
		}
	}
	// Never a scan type that needs raw packets, never a script category that guesses passwords or exploits.
	for _, bad := range []string{"-sS", "-O", "brute", "exploit", "dos", "vuln", "--script-args"} {
		if strings.Contains(argv, bad) {
			t.Errorf("argv contains %q: %s", bad, argv)
		}
	}
	written, _ := os.ReadFile(filepath.Join(dir, "targets.txt"))
	if string(written) != "203.0.113.50\n198.51.100.2\n" {
		t.Errorf("targets: %q", written)
	}
	off, _ := Validate(d, map[string]any{"misconfig_checks": false})
	inv, _ = NmapInvocation("/b", dir, []string{"203.0.113.50"}, []int{22}, off)
	if a := strings.Join(inv.Args, " "); !strings.Contains(a, "--script default ") || strings.Contains(a, "smtp-open-relay") {
		t.Errorf("default scripts only: %s", a)
	}
	for _, bad := range [][]string{{"example.com"}, {"2001:db8::1"}, {"203.0.113.0/24"}, {"203.0.113.50 --script evil"}} {
		if _, err := NmapInvocation("/b", dir, bad, []int{22}, cfg); err == nil {
			t.Errorf("%v accepted as a target", bad)
		}
	}
	for _, bad := range [][]int{{0}, {70000}, {}} {
		if _, err := NmapInvocation("/b", dir, []string{"203.0.113.50"}, bad, cfg); err == nil {
			t.Errorf("ports %v accepted", bad)
		}
	}

	// The report Nmap 7.99 printed for stand-in services: anonymous FTP, an SSH banner, an SMTP
	// server that relays for anyone, a Redis without a password, and one closed port.
	data, err := os.ReadFile(filepath.Join("testdata", "nmap-7.99.xml"))
	if err != nil {
		t.Fatal(err)
	}
	ports, done, err := ParseNmapXML(data)
	if err != nil || len(done) != 1 || len(ports) != 4 {
		t.Fatalf("parsed %d ports, hosts %v: %v", len(ports), done, err)
	}
	by := map[int]NmapPort{}
	for _, p := range ports {
		by[p.Port] = p
		if p.IP != "127.0.0.1" {
			t.Errorf("address of port %d: %q", p.Port, p.IP)
		}
	}
	if _, closed := by[9999]; closed {
		t.Error("a closed port was returned")
	}
	if p := by[22]; p.Name != "ssh" || p.ServiceLabel() != "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6" || len(NmapFindings(p)) != 0 {
		t.Errorf("ssh: %+v", p)
	}
	want := map[int][2]string{21: {"Anonymous FTP login", "medium"}, 25: {"Open mail relay", "high"}, 6379: {"Redis answers without a password", "high"}}
	for port, w := range want {
		fs := NmapFindings(by[port])
		if len(fs) != 1 || fs[0].Name != w[0] || fs[0].Severity != w[1] || fs[0].Evidence == "" {
			t.Errorf("port %d findings: %+v", port, fs)
		}
	}
	if p := by[25]; p.ServiceLabel() != "Postfix smtpd" || len(p.Scripts) != 2 {
		t.Errorf("smtp: %+v", p)
	}
	// A script that only reports its own failure, or says the check did not succeed, is not a finding.
	for _, sc := range []NmapScript{{"redis-info", "ERROR: Script execution failed (use -d to debug)"}, {"smtp-open-relay", "Server doesn't seem to be an open relay, all tests failed"}, {"ftp-anon", "got code 530 'Login incorrect.'"}} {
		if fs := NmapFindings(NmapPort{Port: 1, Scripts: []NmapScript{sc}}); len(fs) != 0 {
			t.Errorf("%s %q raised %+v", sc.ID, sc.Output, fs)
		}
	}
	// A name that only comes from the port table is not an identification.
	guess, _, _ := ParseNmapXML([]byte(`<nmaprun><host><address addr="203.0.113.9" addrtype="ipv4"/><ports><port protocol="tcp" portid="9999"><state state="open"/><service name="abyss" method="table" conf="3"/></port></ports></host>
		<host timedout="true"><address addr="203.0.113.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="probed"/></port></ports></host></nmaprun>`))
	if len(guess) != 1 || guess[0].Name != "" || guess[0].ServiceLabel() != "" {
		t.Errorf("table guess / timed-out host: %+v", guess)
	}
	if _, _, err := ParseNmapXML([]byte("not xml <")); err == nil {
		t.Error("broken output was accepted")
	}
}
