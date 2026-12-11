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
	// The short card offers both reports; an open report offers the other one and a way back.
	kb := fmt.Sprint(c.Keyboard(CardActionSummary))
	if !strings.Contains(kb, "🔍 Nuclei report") || !strings.Contains(kb, "d:"+id) || !strings.Contains(kb, "🛰 Nmap report") || !strings.Contains(kb, "n:"+id) || strings.Contains(kb, "Hide") {
		t.Errorf("keyboard: %s", kb)
	}
	if kb := fmt.Sprint(c.Keyboard(CardActionDetails)); strings.Contains(kb, "Nuclei report") || !strings.Contains(kb, "n:"+id) || !strings.Contains(kb, "▲ Hide") || !strings.Contains(kb, "s:"+id) {
		t.Errorf("keyboard under the Nuclei report: %s", kb)
	}
	if kb := fmt.Sprint(c.Keyboard(CardActionNmap)); strings.Contains(kb, "Nmap report") || !strings.Contains(kb, "d:"+id) || !strings.Contains(kb, "s:"+id) {
		t.Errorf("keyboard under the Nmap report: %s", kb)
	}
	if a, got, ok := ParseCardCallback("n:" + id); !ok || a != CardActionNmap || got != id {
		t.Errorf("the Nmap button's data was refused: %q %q %v", a, got, ok)
	}

	// An address scanned as a host of its own: its own card, with what Nmap found on its ports.
	h := AssetCard{AssetID: id, Host: "203.0.113.25", Project: "Range", Active: true, IsAddress: true, IPs: []string{"203.0.113.25"},
		HTTPChecked: true, Ports: []int{22, 25, 3306}, VulnPermitted: true, NucleiOff: true, ServicesChecked: true,
		Services: []CardService{{Port: 22, Label: "OpenSSH 8.9p1", Name: "ssh", Scripts: []string{"ssh-hostkey"}}, {Port: 25, Label: "Postfix smtpd", Name: "smtp", Scripts: []string{"smtp-commands", "smtp-open-relay"}}, {Port: 3306}},
		Findings: []CardFinding{{Severity: "high", Name: "Open mail relay", TemplateID: "nmap/smtp-open-relay", MatchedAt: "tcp://203.0.113.25:25"}}}
	hs := h.View(CardActionSummary, now)
	for _, want := range []string{"🆕 <b>New host</b>", "<code>203.0.113.25</code>", "Ports:</b> 22, 25, 3306", "Services:</b> 22 OpenSSH 8.9p1, 25 Postfix smtpd", "Vulnerabilities:</b> 1 (1 high)"} {
		if !strings.Contains(hs, want) {
			t.Errorf("address card lacks %q:\n%s", want, hs)
		}
	}
	if strings.Contains(hs, "New subdomain") || strings.Contains(hs, "<b>IP:</b>") {
		t.Errorf("an address card is not a subdomain card and does not repeat the address:\n%s", hs)
	}
	hn := h.View(CardActionNmap, now)
	for _, want := range []string{"🛰 <b>Nmap report</b>", "🚪 <b>22</b> · OpenSSH 8.9p1 (ssh)", "🚪 <b>25</b> · Postfix smtpd (smtp)", "<code>smtp-commands, smtp-open-relay</code>", "🚪 <b>3306</b> · not identified",
		"🔴 <b>HIGH</b> · Open mail relay", "<code>tcp://203.0.113.25:25</code>", "As of 2026-12-08 14:05 UTC"} {
		if !strings.Contains(hn, want) {
			t.Errorf("Nmap report lacks %q:\n%s", want, hn)
		}
	}
	if !strings.HasPrefix(hn, hs) || strings.Contains(hn, "Nuclei report") {
		t.Errorf("the Nmap report grows the short card and holds only Nmap's part:\n%s", hn)
	}
	// The Nuclei report does not list Nmap's findings, and says when Nuclei is off.
	if hd := h.View(CardActionDetails, now); strings.Contains(hd, "Open mail relay") || !strings.Contains(hd, "Nuclei is off in this project") {
		t.Errorf("Nuclei report of a host only Nmap looked at:\n%s", hd)
	}
	for name, tc := range map[string]struct {
		c    AssetCard
		want string
	}{
		"nmap off":      {AssetCard{Host: "a.t", Active: true, VulnPermitted: true, NmapOff: true}, "service scan is off in this project"},
		"not permitted": {AssetCard{Host: "a.t", Active: true}, "does not run vulnerability checks"},
		"not examined":  {AssetCard{Host: "a.t", Active: true, VulnPermitted: true}, "Not examined:"},
		"nothing":       {AssetCard{Host: "a.t", Active: true, VulnPermitted: true, ServicesChecked: true}, "found nothing to report"},
		"clean":         {AssetCard{Host: "a.t", Active: true, VulnPermitted: true, ServicesChecked: true, Services: []CardService{{Port: 22, Label: "OpenSSH", Name: "ssh"}}}, "No misconfiguration found"},
	} {
		if s := tc.c.View(CardActionNmap, now); !strings.Contains(s, tc.want) {
			t.Errorf("Nmap report, %s: lacks %q:\n%s", name, tc.want, s)
		}
	}
	// A known host on which something changed: the card says what, and stays the head of the message
	// while a report is open.
	u := h
	u.ButtonID = "01a260c2-9d1c-7046-8d21-645ba7342ba6"
	u.Updates = []string{"Port 3000 is now open on 203.0.113.25 — a web server answers there <b>", "High: Grafana v8.x - Arbitrary File Read — http://203.0.113.25:3000/x"}
	us := u.View(CardActionSummary, now)
	for _, want := range []string{"🔔 <b>Changes on a host</b>", "<b>What changed</b>", "• Port 3000 is now open on 203.0.113.25 — a web server answers there &lt;b&gt;", "• High: Grafana v8.x - Arbitrary File Read", "Ports:</b> 22, 25, 3306"} {
		if !strings.Contains(us, want) {
			t.Errorf("update card lacks %q:\n%s", want, us)
		}
	}
	if strings.Contains(us, "New host") {
		t.Errorf("a known host is not new:\n%s", us)
	}
	if rep := u.Report(CardActionNmap, now, TelegramMaxText-len([]rune(us))); !strings.HasPrefix(rep, "\n") || !strings.Contains(rep, "Nmap report") || u.Report(CardActionSummary, now, 100) != "" {
		t.Errorf("report under a card: %q", rep)
	}
	if kb := fmt.Sprint(u.Keyboard(CardActionSummary)); !strings.Contains(kb, "d:"+u.ButtonID) || strings.Contains(kb, id) {
		t.Errorf("the buttons carry the delivery's ID: %s", kb)
	}
	// A name the virtual host scan found says so in its heading, and does not claim it "does not resolve yet".
	vh := AssetCard{AssetID: id, Host: "test4.corp.test", Project: "Corp", Active: true, FoundByVHost: true,
		Updates: []string{"Found by the virtual host scan — hidden site: test4.corp.test is served by 203.0.113.9:80 (HTTP 200) but does not resolve in DNS"}}
	vs := vh.View(CardActionSummary, now)
	for _, want := range []string{"🕵️ <b>Found by virtual host scan</b>", "<code>test4.corp.test</code>", "• Found by the virtual host scan — hidden site: test4.corp.test is served by 203.0.113.9:80", "no DNS record; the name only answers on the server named above"} {
		if !strings.Contains(vs, want) {
			t.Errorf("virtual host card lacks %q:\n%s", want, vs)
		}
	}
	if strings.Contains(vs, "does not resolve yet") || strings.Contains(vs, "Changes on a host") {
		t.Errorf("virtual host card:\n%s", vs)
	}
	lots := u
	for i := 0; i < 30; i++ {
		lots.Updates = append(lots.Updates, fmt.Sprintf("change %d", i))
	}
	if ls := lots.View(CardActionSummary, now); !strings.Contains(ls, "… and 24 more change(s)") {
		t.Errorf("a long list of changes is shortened:\n%s", ls)
	}

	// Many ports still fit one message.
	wide := h
	wide.Services = nil
	for i := 0; i < 400; i++ {
		wide.Services = append(wide.Services, CardService{Port: 1000 + i, Label: strings.Repeat("L", 200), Name: "x", Scripts: []string{strings.Repeat("s", 60), "b", "c", "d", "e", "f", "g"}})
	}
	if w := wide.View(CardActionNmap, now); len([]rune(w)) > TelegramMaxText || !strings.Contains(w, "more port(s)") || strings.Count(w, "<code>") != strings.Count(w, "</code>") {
		t.Errorf("a long Nmap report is %d characters and must be cut cleanly", len([]rune(w)))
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
