package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// Telegram asset cards: one message per newly found host (a hostname, or an address that is scanned
// as a host of its own), short by default, with two buttons that expand it in place: one to the
// vulnerability check's findings (Nuclei), one to what the service scan found on its ports (Nmap).
//
// Everything shown comes from discovery tools and from the scanned hosts themselves (page titles,
// server banners, template names), so every value is escaped for Telegram's HTML mode and cut to a
// sensible length. Hostnames and URLs are put in <code> so that Telegram does not turn them into
// links that someone could tap by accident.

// CardFinding is one open vulnerability finding of a host.
type CardFinding struct {
	Severity   string
	Name       string
	TemplateID string
	MatchedAt  string
}

// AssetCard is what a card shows about one host.
type AssetCard struct {
	AssetID string // UUID of the asset
	// ButtonID is what the buttons carry: the ID of the delivery. Empty: the asset's ID (older cards).
	ButtonID string
	Host    string
	Project string
	Active  bool

	IPs        []string
	CDNChecked bool
	CDNName    string

	HTTPChecked bool
	HTTPUp      bool
	HTTPStatus  int
	HTTPTitle   string
	HTTPServer  string
	Tech        []string
	Ports       []int

	// VulnPermitted is false when the project does not run vulnerability checks at all.
	VulnPermitted bool
	// VulnStatus is the host's coverage: "" (never checked), checked, incomplete, skipped.
	VulnStatus string
	VulnDetail string
	Findings   []CardFinding // most severe first; the service scan's are the ones named "nmap/…"

	// Updates: what changed on a host that was already known, in the scan the card is about (event
	// summaries, oldest first). Empty on the card of a newly found host.
	Updates []string

	// FoundByVHost: the card is about a name the virtual host scan found on a server (in Updates).
	FoundByVHost bool

	// IsAddress: the host is an IP address scanned as a target of its own, not a hostname.
	IsAddress bool
	// NucleiOff / NmapOff: the project allows vulnerability checks but does not run this checker.
	NucleiOff, NmapOff bool
	// ServicesChecked: the service scan examined this host; Services is what it found per port.
	ServicesChecked bool
	Services        []CardService
}

// CardService is what the service scan found on one port that is not a web server.
type CardService struct {
	Port    int
	Label   string   // "OpenSSH 8.9p1", or the protocol when the program is unknown, or ""
	Name    string   // the protocol: ssh, smtp, …
	Scripts []string // the checks that reported something
}

func (c AssetCard) split() (nuclei, nmap []CardFinding) {
	for _, f := range c.Findings {
		if strings.HasPrefix(f.TemplateID, "nmap/") {
			nmap = append(nmap, f)
		} else {
			nuclei = append(nuclei, f)
		}
	}
	return nuclei, nmap
}

// LoadAssetCard reads what a card shows about one asset. ok is false when the asset is not a host
// that is in scope: DNS records get no card, and an address only when it is scanned as a host of its
// own (a target, or a member of a target range that answered).
func LoadAssetCard(ctx context.Context, q *db.Queries, id uuid.UUID) (card AssetCard, ok bool, err error) {
	row, err := q.GetAssetCard(ctx, id)
	if err != nil {
		return AssetCard{}, false, err
	}
	isAddress := row.Type == "ip_address" && len(row.Ips) > 0
	if (row.Type != "subdomain" && row.Type != "root_domain" && !isAddress) || row.ScopeStatus != "in_scope" {
		return AssetCard{}, false, nil
	}
	card = AssetCard{AssetID: row.ID.String(), Host: row.Value, Project: row.ProjectName, Active: row.Status == "active",
		IPs: row.Ips, CDNChecked: row.CdnChecked, CDNName: row.CdnName,
		HTTPChecked: row.HttpChecked, HTTPUp: row.HttpUp, HTTPStatus: int(row.HttpStatus), HTTPTitle: row.HttpTitle, HTTPServer: row.HttpServer,
		Tech: row.Tech, VulnPermitted: int(row.MaxIntrusiveness) >= 3, VulnStatus: row.VulnStatus, VulnDetail: row.VulnDetail,
		IsAddress: isAddress, NucleiOff: !row.NucleiOn, NmapOff: !row.NmapOn, ServicesChecked: row.ServicesChecked}
	var services []struct {
		Port    int    `json:"port"`
		Name    string `json:"name"`
		Product string `json:"product"`
		Version string `json:"version"`
		Scripts []struct {
			ID string `json:"id"`
		} `json:"scripts"`
	}
	_ = json.Unmarshal(row.PortServices, &services)
	for _, sv := range services {
		cs := CardService{Port: sv.Port, Name: sv.Name, Label: strings.TrimSpace(sv.Product + " " + sv.Version)}
		if cs.Label == "" {
			cs.Label = sv.Name
		}
		for _, sc := range sv.Scripts {
			cs.Scripts = append(cs.Scripts, sc.ID)
		}
		card.Services = append(card.Services, cs)
	}
	for _, p := range row.Ports {
		card.Ports = append(card.Ports, int(p))
	}
	vulns, err := q.ListAssetOpenVulnerabilities(ctx, id)
	if err != nil {
		return AssetCard{}, false, err
	}
	for _, v := range vulns {
		card.Findings = append(card.Findings, CardFinding{Severity: v.Severity, Name: v.Name, TemplateID: v.TemplateID, MatchedAt: v.MatchedAt})
	}
	return card, true, nil
}

// CardsEnabled reports whether a channel sends asset cards: Telegram channels do unless the option
// was switched off.
func CardsEnabled(kind string, config map[string]any) bool {
	if kind != "telegram" {
		return false
	}
	on, set := config["asset_cards"].(bool)
	return !set || on
}

// MaxCardsPerScan bounds the separate messages one scan can send to one channel; further new hosts
// are listed in the scan's digest instead.
const MaxCardsPerScan = 40

const (
	// TelegramMaxText is Telegram's limit for one message, in characters.
	TelegramMaxText = 4096
	cardMaxFindings = 12
	cardMaxIPs      = 4
	cardMaxTech     = 8
	cardMaxPorts    = 12
	cardMaxServices = 20
	cardMaxUpdates  = 8
)

var severityMark = map[string]string{"critical": "🟣", "high": "🔴", "medium": "🟠", "low": "🟡", "info": "🔵"}

var severityOrder = []string{"critical", "high", "medium", "low", "info"}

func esc(s string, maxRunes int) string {
	return html.EscapeString(cleanText(s, maxRunes))
}

func joinLimited(items []string, limit, maxRunes int) string {
	shown := items
	if len(shown) > limit {
		shown = shown[:limit]
	}
	parts := make([]string, 0, len(shown))
	for _, it := range shown {
		parts = append(parts, esc(it, maxRunes))
	}
	out := strings.Join(parts, ", ")
	if more := len(items) - len(shown); more > 0 {
		out += fmt.Sprintf(" +%d more", more)
	}
	return out
}

// severitySummary renders "3 (1 high, 2 medium)".
func severitySummary(fs []CardFinding) string {
	counts := map[string]int{}
	for _, f := range fs {
		counts[f.Severity]++
	}
	var parts []string
	for _, s := range severityOrder {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	return fmt.Sprintf("%d (%s)", len(fs), strings.Join(parts, ", "))
}

func (c AssetCard) summaryLines() []string {
	var l []string
	title := "🆕 <b>New subdomain</b>"
	if c.IsAddress {
		title = "🆕 <b>New host</b>"
	}
	if len(c.Updates) > 0 {
		title = "🔔 <b>Changes on a host</b>"
	}
	if c.FoundByVHost {
		title = "🕵️ <b>Found by virtual host scan</b>"
	}
	l = append(l, title, "<code>"+esc(c.Host, 253)+"</code>", "📁 "+esc(c.Project, 80), "")
	if len(c.Updates) > 0 {
		l = append(l, "<b>What changed</b>")
		for i, u := range c.Updates {
			if i >= cardMaxUpdates {
				l = append(l, fmt.Sprintf("… and %d more change(s)", len(c.Updates)-i))
				break
			}
			l = append(l, "• "+esc(u, 240))
		}
		l = append(l, "")
	}
	if c.IsAddress {
		// the host is the address
	} else if c.FoundByVHost && len(c.IPs) == 0 {
		l = append(l, "🌐 <b>IP:</b> no DNS record; the name only answers on the server named above")
	} else if len(c.IPs) > 0 {
		l = append(l, "🌐 <b>IP:</b> <code>"+joinLimited(c.IPs, cardMaxIPs, 45)+"</code>")
	} else {
		l = append(l, "🌐 <b>IP:</b> does not resolve yet")
	}
	switch {
	case c.CDNName != "":
		l = append(l, "🛡 <b>CDN / WAF:</b> yes, "+esc(c.CDNName, 40))
	case c.CDNChecked:
		l = append(l, "🛡 <b>CDN / WAF:</b> none recognised")
	}
	switch {
	case c.HTTPUp:
		line := "🔗 <b>Web:</b> HTTP " + strconv.Itoa(c.HTTPStatus)
		if c.HTTPTitle != "" {
			line += " · " + esc(c.HTTPTitle, 60)
		}
		l = append(l, line)
	case c.HTTPChecked:
		l = append(l, "🔗 <b>Web:</b> no web server answered")
	}
	tech := append([]string{}, c.Tech...)
	if c.HTTPServer != "" {
		known := false
		for _, t := range tech {
			if strings.EqualFold(t, c.HTTPServer) || strings.HasPrefix(strings.ToLower(c.HTTPServer), strings.ToLower(t)) {
				known = true
			}
		}
		if !known {
			tech = append([]string{c.HTTPServer}, tech...)
		}
	}
	if len(tech) > 0 {
		l = append(l, "⚙️ <b>Tech:</b> "+joinLimited(tech, cardMaxTech, 40))
	}
	if len(c.Ports) > 0 {
		ports := append([]int{}, c.Ports...)
		sort.Ints(ports)
		ps := make([]string, len(ports))
		for i, p := range ports {
			ps[i] = strconv.Itoa(p)
		}
		l = append(l, "🚪 <b>Ports:</b> "+joinLimited(ps, cardMaxPorts, 5))
	}
	if len(c.Services) > 0 {
		var named []string
		for _, sv := range c.Services {
			if sv.Label != "" {
				named = append(named, strconv.Itoa(sv.Port)+" "+sv.Label)
			}
		}
		if len(named) > 0 {
			l = append(l, "🧩 <b>Services:</b> "+joinLimited(named, 6, 40))
		}
	}
	switch {
	case len(c.Findings) > 0:
		l = append(l, "🐞 <b>Vulnerabilities:</b> "+severitySummary(c.Findings))
	case !c.VulnPermitted:
		l = append(l, "🐞 <b>Vulnerabilities:</b> not checked in this project")
	case c.VulnStatus == "checked":
		l = append(l, "✅ <b>Vulnerabilities:</b> none found")
	case c.VulnStatus == "incomplete":
		l = append(l, "⏳ <b>Vulnerabilities:</b> check did not finish")
	case c.NucleiOff && c.ServicesChecked:
		l = append(l, "➖ <b>Vulnerabilities:</b> none found by Nmap; Nuclei is off in this project")
	case c.NucleiOff:
		l = append(l, "➖ <b>Vulnerabilities:</b> not checked (Nuclei is off in this project)")
	default:
		l = append(l, "➖ <b>Vulnerabilities:</b> not checked")
	}
	return l
}

func findingLines(fs []CardFinding, maxFindings int) []string {
	var l []string
	for i, f := range fs {
		if i >= maxFindings {
			l = append(l, "", fmt.Sprintf("… and %d more. Open the host in Watchtower for the full list.", len(fs)-i))
			break
		}
		mark := severityMark[f.Severity]
		if mark == "" {
			mark = "⚪"
		}
		l = append(l, "", mark+" <b>"+esc(strings.ToUpper(f.Severity), 10)+"</b> · "+esc(f.Name, 90))
		if f.TemplateID != "" {
			l = append(l, "   <code>"+esc(f.TemplateID, 80)+"</code>")
		}
		if f.MatchedAt != "" {
			l = append(l, "   <code>"+esc(f.MatchedAt, 160)+"</code>")
		}
	}
	return l
}

// nmapLines is the service scan's report: what runs on each port that is not a web server, and the
// misconfigurations its checks showed.
func (c AssetCard) nmapLines(now time.Time, maxItems int) []string {
	_, findings := c.split()
	l := []string{"", "━━━━━━━━━━━━", "🛰 <b>Nmap report</b>"}
	switch {
	case !c.VulnPermitted:
		l = append(l, "This project does not run vulnerability checks, and the Nmap service scan is one of them.")
	case c.NmapOff:
		l = append(l, "The Nmap service scan is off in this project. Tick it in the project's tools to turn it on.")
	case !c.ServicesChecked:
		l = append(l, "Not examined: the host has no open port besides its web servers, is behind a CDN, or the scan did not get to it.")
	case len(c.Services) == 0:
		l = append(l, "Nmap found nothing to report on the ports that are not web servers.")
	}
	for i, sv := range c.Services {
		if i >= maxItems {
			l = append(l, "", fmt.Sprintf("… and %d more port(s). Open the host in Watchtower for the full list.", len(c.Services)-i))
			break
		}
		what := "not identified"
		if sv.Label != "" {
			what = esc(sv.Label, 80)
			if sv.Name != "" && !strings.EqualFold(sv.Name, sv.Label) {
				what += " (" + esc(sv.Name, 20) + ")"
			}
		}
		l = append(l, "", "🚪 <b>"+strconv.Itoa(sv.Port)+"</b> · "+what)
		if len(sv.Scripts) > 0 {
			l = append(l, "   checks that answered: <code>"+joinLimited(sv.Scripts, 6, 30)+"</code>")
		}
	}
	if c.ServicesChecked && !c.NmapOff {
		if len(findings) == 0 {
			l = append(l, "", "✅ No misconfiguration found by its checks.")
		} else {
			l = append(l, findingLines(findings, maxItems)...)
		}
	}
	l = append(l, "", "<i>As of "+now.UTC().Format("2006-01-02 15:04")+" UTC</i>")
	return l
}

func (c AssetCard) detailLines(now time.Time, maxFindings int) []string {
	c.Findings, _ = c.split() // a copy: the Nmap findings are in the other report
	l := []string{"", "━━━━━━━━━━━━", "🔍 <b>Nuclei report</b>"}
	switch {
	case !c.VulnPermitted:
		l = append(l, "This project does not run vulnerability checks. Tick Nuclei in the project's tools to turn them on.")
	case c.NucleiOff && len(c.Findings) == 0:
		l = append(l, "Nuclei is off in this project. Tick it in the project's tools to turn it on.")
	case len(c.Findings) == 0 && c.VulnStatus == "checked":
		l = append(l, "Nuclei checked this host and found nothing within the project's template policy.")
	case len(c.Findings) == 0:
		why := "it has not been checked yet"
		if c.VulnDetail != "" {
			why = c.VulnDetail
		} else if c.VulnStatus == "incomplete" {
			why = "the check did not finish"
		}
		l = append(l, "Not checked: "+esc(why, 200)+".")
	}
	l = append(l, findingLines(c.Findings, maxFindings)...)
	if c.VulnStatus == "incomplete" && len(c.Findings) > 0 {
		l = append(l, "", "⏳ The last check of this host did not finish; there may be more.")
	}
	l = append(l, "", "<i>As of "+now.UTC().Format("2006-01-02 15:04")+" UTC</i>")
	return l
}

// Text renders the card in Telegram's HTML mode: the short form, or with the Nuclei report when
// expanded. The result always fits one Telegram message.
func (c AssetCard) Text(expanded bool, now time.Time) string {
	if expanded {
		return c.View(CardActionDetails, now)
	}
	return c.View(CardActionSummary, now)
}

// View renders the card as one of its buttons asks: CardActionSummary for the short form,
// CardActionDetails with the Nuclei report, CardActionNmap with the Nmap report.
func (c AssetCard) View(view string, now time.Time) string {
	lines := c.summaryLines()
	if !c.Active {
		lines = append(lines, "", "⚠️ This host is no longer active.")
	}
	head := strings.Join(lines, "\n")
	return head + c.Report(view, now, TelegramMaxText-len([]rune(head)))
}

// Report is what a report button adds under a card's short form, cut to fit budget characters:
// the Nuclei report for CardActionDetails, the Nmap report for CardActionNmap, nothing otherwise.
// Long names and addresses can make a full list too much for one message: fewer entries are listed,
// and the text says how many are left out, rather than being cut somewhere.
func (c AssetCard) Report(view string, now time.Time, budget int) string {
	build, most := c.detailLines, cardMaxFindings
	switch view {
	case CardActionDetails:
	case CardActionNmap:
		build, most = c.nmapLines, cardMaxServices
	default:
		return ""
	}
	for n := most; ; n-- {
		out := "\n" + strings.Join(build(now, n), "\n")
		if len([]rune(out)) <= budget || n <= 1 {
			return out
		}
	}
}

// Callback data of the card's buttons: "d:<id>" asks for the Nuclei report, "n:<id>" for the Nmap
// report, "s:<id>" for the short form again. The ID is that of the delivery (the message as sent),
// so a press leads back to the very card; cards sent by earlier versions carry the asset's ID.
// Telegram allows 64 bytes; this is 38.
const (
	CardActionDetails = "d"
	CardActionNmap    = "n"
	CardActionSummary = "s"
)

// Keyboard is the inline keyboard under a card showing the given view: a button for each report
// that is not on screen, and one to fold an open report away.
func (c AssetCard) Keyboard(view string) map[string]any {
	btn := func(text, action string) map[string]string {
		id := c.ButtonID
		if id == "" {
			id = c.AssetID
		}
		return map[string]string{"text": text, "callback_data": action + ":" + id}
	}
	var row []map[string]string
	if view != CardActionDetails {
		row = append(row, btn("🔍 Nuclei report", CardActionDetails))
	}
	if view != CardActionNmap {
		row = append(row, btn("🛰 Nmap report", CardActionNmap))
	}
	if view == CardActionDetails || view == CardActionNmap {
		row = append(row, btn("▲ Hide", CardActionSummary))
	}
	return map[string]any{"inline_keyboard": [][]map[string]string{row}}
}

// ParseCardCallback splits a button's callback data. The data comes back from Telegram and is
// therefore untrusted: anything that is not exactly an action and a UUID is refused.
func ParseCardCallback(data string) (action, assetID string, ok bool) {
	if len(data) != 38 || data[1] != ':' {
		return "", "", false
	}
	action, assetID = data[:1], data[2:]
	if action != CardActionDetails && action != CardActionSummary && action != CardActionNmap {
		return "", "", false
	}
	for i, r := range assetID {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return "", "", false
			}
		default:
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
				return "", "", false
			}
		}
	}
	return action, assetID, true
}
