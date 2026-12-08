package notify

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestAssetCard(t *testing.T) {
	now := time.Date(2026, 12, 8, 14, 5, 0, 0, time.UTC)
	const id = "01a252b6-7180-7c44-b339-da958358d622"
	c := AssetCard{AssetID: id, Host: "api.acme.test", Project: "Acme <prod>", Active: true,
		IPs: []string{"192.0.2.10", "2001:db8::10"}, CDNChecked: true, CDNName: "cloudflare",
		HTTPChecked: true, HTTPUp: true, HTTPStatus: 200, HTTPTitle: `Login <script>alert(1)</script> & more`, HTTPServer: "nginx/1.25",
		Tech: []string{"Nginx", "React"}, Ports: []int{443, 80},
		VulnPermitted: true, VulnStatus: "checked",
		Findings: []CardFinding{
			{Severity: "high", Name: "Apache <2.4.50 Path Traversal", TemplateID: "CVE-2021-41773", MatchedAt: "https://api.acme.test/cgi-bin/.%2e/etc/passwd"},
			{Severity: "medium", Name: "Git config exposed", TemplateID: "git-config", MatchedAt: "https://api.acme.test/.git/config"},
			{Severity: "medium", Name: "Env file", TemplateID: "generic-env", MatchedAt: "https://api.acme.test/.env"},
		}}
	short := c.Text(false, now)
	for _, want := range []string{"🆕 <b>New subdomain</b>", "<code>api.acme.test</code>", "Acme &lt;prod&gt;", "<code>192.0.2.10, 2001:db8::10</code>",
		"CDN / WAF:</b> yes, cloudflare", "HTTP 200 · Login &lt;script&gt;alert(1)&lt;/script&gt; &amp; more", "Tech:</b> Nginx, React",
		"Ports:</b> 80, 443", "Vulnerabilities:</b> 3 (1 high, 2 medium)"} {
		if !strings.Contains(short, want) {
			t.Errorf("short card lacks %q:\n%s", want, short)
		}
	}
	if strings.Contains(short, "<script>") || strings.Contains(short, "Nuclei report") || strings.Contains(short, "CVE-2021-41773") {
		t.Errorf("the short card must escape text from the scanned host and hold no findings:\n%s", short)
	}
	if strings.Count(short, "Nginx")+strings.Count(short, "nginx") != 1 {
		t.Errorf("the web server is listed once when a technology already names it:\n%s", short)
	}
	long := c.Text(true, now)
	for _, want := range []string{"🔍 <b>Nuclei report</b>", "🔴 <b>HIGH</b> · Apache &lt;2.4.50 Path Traversal", "<code>CVE-2021-41773</code>",
		"<code>https://api.acme.test/cgi-bin/.%2e/etc/passwd</code>", "🟠 <b>MEDIUM</b> · Git config exposed", "As of 2026-12-08 14:05 UTC"} {
		if !strings.Contains(long, want) {
			t.Errorf("expanded card lacks %q:\n%s", want, long)
		}
	}
	if !strings.HasPrefix(long, short) {
		t.Error("the expanded card starts with the short card, so the message grows in place")
	}

	// The button toggles between the two forms and carries only the asset ID.
	kb := fmt.Sprint(c.Keyboard(false))
	if !strings.Contains(kb, "🔍 Details") || !strings.Contains(kb, "d:"+id) {
		t.Errorf("keyboard: %s", kb)
	}
	if kb := fmt.Sprint(c.Keyboard(true)); !strings.Contains(kb, "Hide details") || !strings.Contains(kb, "s:"+id) {
		t.Errorf("expanded keyboard: %s", kb)
	}

	// What is said when there is nothing to list.
	for name, tc := range map[string]struct {
		c           AssetCard
		short, long string
	}{
		"clean":       {AssetCard{Host: "a.t", Active: true, VulnPermitted: true, VulnStatus: "checked"}, "none found", "found nothing"},
		"not allowed": {AssetCard{Host: "a.t", Active: true}, "not checked in this project", "does not run vulnerability checks"},
		"skipped":     {AssetCard{Host: "a.t", Active: true, VulnPermitted: true, VulnStatus: "skipped", VulnDetail: "does not answer HTTP"}, "not checked", "Not checked: does not answer HTTP."},
		"incomplete":  {AssetCard{Host: "a.t", Active: true, VulnPermitted: true, VulnStatus: "incomplete"}, "did not finish", "the check did not finish"},
		"unresolved":  {AssetCard{Host: "a.t", Active: true}, "does not resolve yet", ""},
		"no web":      {AssetCard{Host: "a.t", Active: true, IPs: []string{"192.0.2.1"}, HTTPChecked: true}, "no web server answered", ""},
		"no cdn":      {AssetCard{Host: "a.t", Active: true, CDNChecked: true}, "none recognised", ""},
		"inactive":    {AssetCard{Host: "a.t"}, "no longer active", ""},
	} {
		if s := tc.c.Text(false, now); !strings.Contains(s, tc.short) {
			t.Errorf("%s: short card lacks %q:\n%s", name, tc.short, s)
		}
		if s := tc.c.Text(true, now); tc.long != "" && !strings.Contains(s, tc.long) {
			t.Errorf("%s: expanded card lacks %q:\n%s", name, tc.long, s)
		}
	}

	// Many findings and long values still fit one Telegram message and never end inside a tag.
	big := c
	big.Findings = nil
	for i := 0; i < 150; i++ {
		big.Findings = append(big.Findings, CardFinding{Severity: "low", Name: strings.Repeat("N", 300), TemplateID: strings.Repeat("t", 300), MatchedAt: "https://api.acme.test/" + strings.Repeat("p", 2000)})
	}
	huge := big.Text(true, now)
	if n := len([]rune(huge)); n > TelegramMaxText {
		t.Errorf("expanded card is %d characters, Telegram allows %d", n, TelegramMaxText)
	}
	if !regexp.MustCompile(`… and 1[34][0-9] more\.`).MatchString(huge) || !strings.Contains(huge, "As of 2026-12-08") || strings.Count(huge, "<code>") != strings.Count(huge, "</code>") || strings.Count(huge, "<b>") != strings.Count(huge, "</b>") {
		t.Errorf("long card is cut cleanly:\n%s", huge[len(huge)-300:])
	}
	many := AssetCard{Host: "a.t", Active: true, IPs: []string{"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "1.1.1.6"}}
	if s := many.Text(false, now); !strings.Contains(s, "1.1.1.4 +2 more") {
		t.Errorf("address list is shortened: %s", s)
	}

	// Callback data is validated strictly.
	if a, got, ok := ParseCardCallback("d:" + id); !ok || a != CardActionDetails || got != id {
		t.Errorf("valid data refused: %q %q %v", a, got, ok)
	}
	for _, bad := range []string{"", "d:", "x:" + id, "d:" + strings.ToUpper(id), "d:" + id + "x", "d;" + id, "d:" + strings.Repeat("z", 36),
		"d:01a252b6-7180-7c44-b339_da958358d622", "d:'; DROP TABLE assets; --aaaaaaaaaaaaa"} {
		if _, _, ok := ParseCardCallback(bad); ok {
			t.Errorf("callback data %q must be refused", bad)
		}
	}
	if !CardsEnabled("telegram", map[string]any{}) || !CardsEnabled("telegram", map[string]any{"asset_cards": true}) ||
		CardsEnabled("telegram", map[string]any{"asset_cards": false}) || CardsEnabled("mattermost", map[string]any{}) {
		t.Error("cards are on for Telegram channels unless switched off, and never for other kinds")
	}
}
