package notify

import (
	"context"
	"fmt"
	"html"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// Telegram asset cards: one message per newly found host, short by default, with a button that
// expands it in place to the vulnerability check's findings.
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
	AssetID string // UUID; goes into the button's callback data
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
	Findings   []CardFinding // most severe first
}

// LoadAssetCard reads what a card shows about one asset. ok is false when the asset is not a host
// that is in scope (addresses and DNS records get no card).
func LoadAssetCard(ctx context.Context, q *db.Queries, id uuid.UUID) (card AssetCard, ok bool, err error) {
	row, err := q.GetAssetCard(ctx, id)
	if err != nil {
		return AssetCard{}, false, err
	}
	if (row.Type != "subdomain" && row.Type != "root_domain") || row.ScopeStatus != "in_scope" {
		return AssetCard{}, false, nil
	}
	card = AssetCard{AssetID: row.ID.String(), Host: row.Value, Project: row.ProjectName, Active: row.Status == "active",
		IPs: row.Ips, CDNChecked: row.CdnChecked, CDNName: row.CdnName,
		HTTPChecked: row.HttpChecked, HTTPUp: row.HttpUp, HTTPStatus: int(row.HttpStatus), HTTPTitle: row.HttpTitle, HTTPServer: row.HttpServer,
		Tech: row.Tech, VulnPermitted: int(row.MaxIntrusiveness) >= 3, VulnStatus: row.VulnStatus, VulnDetail: row.VulnDetail}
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
	l = append(l, "🆕 <b>New subdomain</b>", "<code>"+esc(c.Host, 253)+"</code>", "📁 "+esc(c.Project, 80), "")
	if len(c.IPs) > 0 {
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
	switch {
	case len(c.Findings) > 0:
		l = append(l, "🐞 <b>Vulnerabilities:</b> "+severitySummary(c.Findings))
	case !c.VulnPermitted:
		l = append(l, "🐞 <b>Vulnerabilities:</b> not checked in this project")
	case c.VulnStatus == "checked":
		l = append(l, "✅ <b>Vulnerabilities:</b> none found")
	case c.VulnStatus == "incomplete":
		l = append(l, "⏳ <b>Vulnerabilities:</b> check did not finish")
	default:
		l = append(l, "➖ <b>Vulnerabilities:</b> not checked")
	}
	return l
}

func (c AssetCard) detailLines(now time.Time, maxFindings int) []string {
	l := []string{"", "━━━━━━━━━━━━", "🔍 <b>Nuclei report</b>"}
	switch {
	case !c.VulnPermitted:
		l = append(l, "This project does not run vulnerability checks. Tick Nuclei in the project's tools to turn them on.")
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
	for i, f := range c.Findings {
		if i >= maxFindings {
			l = append(l, "", fmt.Sprintf("… and %d more. Open the host in Watchtower for the full list.", len(c.Findings)-i))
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
	if c.VulnStatus == "incomplete" && len(c.Findings) > 0 {
		l = append(l, "", "⏳ The last check of this host did not finish; there may be more.")
	}
	l = append(l, "", "<i>As of "+now.UTC().Format("2006-01-02 15:04")+" UTC</i>")
	return l
}

// Text renders the card in Telegram's HTML mode: the short form, or with the Nuclei report when
// expanded. The result always fits one Telegram message.
func (c AssetCard) Text(expanded bool, now time.Time) string {
	lines := c.summaryLines()
	if !c.Active {
		lines = append(lines, "", "⚠️ This host is no longer active.")
	}
	if !expanded {
		return strings.Join(lines, "\n")
	}
	// Long names and addresses can make twelve findings too much for one message: list fewer, and
	// say how many are left out, rather than cut the text somewhere.
	for n := cardMaxFindings; ; n-- {
		out := strings.Join(append(append([]string{}, lines...), c.detailLines(now, n)...), "\n")
		if len([]rune(out)) <= TelegramMaxText || n <= 1 {
			return out
		}
	}
}

// Callback data of the card's button: "d:<asset id>" asks for the details, "s:<asset id>" for the
// short form again. Telegram allows 64 bytes; this is 38.
const (
	CardActionDetails = "d"
	CardActionSummary = "s"
)

// Keyboard is the inline keyboard under a card.
func (c AssetCard) Keyboard(expanded bool) map[string]any {
	text, action := "🔍 Details", CardActionDetails
	if expanded {
		text, action = "▲ Hide details", CardActionSummary
	}
	return map[string]any{"inline_keyboard": [][]map[string]string{{{"text": text, "callback_data": action + ":" + c.AssetID}}}}
}

// ParseCardCallback splits a button's callback data. The data comes back from Telegram and is
// therefore untrusted: anything that is not exactly an action and a UUID is refused.
func ParseCardCallback(data string) (action, assetID string, ok bool) {
	if len(data) != 38 || data[1] != ':' {
		return "", "", false
	}
	action, assetID = data[:1], data[2:]
	if action != CardActionDetails && action != CardActionSummary {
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
