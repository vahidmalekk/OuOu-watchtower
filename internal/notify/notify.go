// Package notify formats and delivers notifications. Providers implement one small interface;
// every outbound request goes through the network policy in netpolicy.go.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// EventTypes lists every event type in the order the UI presents them.
var EventTypes = []string{"ASSET_DISCOVERED", "ASSET_REDISCOVERED", "ASSET_VERIFIED", "ASSET_INACTIVE", "DNS_RECORD_ADDED",
	"DNS_RECORD_REMOVED", "IP_ADDRESS_CHANGED", "PORT_OPENED", "PORT_CLOSED", "HTTP_STATUS_CHANGED", "VHOST_FOUND", "SCAN_COMPLETED", "SCAN_FAILED", "TOOL_FAILED"}

// VulnEventTypes are reported according to a channel's vulnerability severity threshold, not its
// event-type selection.
var VulnEventTypes = []string{"VULNERABILITY_FOUND", "VULNERABILITY_RESOLVED"}

// AlertKind is one of the changes that are raised as an alert: shown on the Alerts page and listed
// first, under their own heading, in the message a channel gets after a scan.
type AlertKind struct {
	Kind  string // name in the API and the UI
	Type  string // the event type behind it
	Title string
}

// AlertKinds lists the alerts in the order they are presented.
var AlertKinds = []AlertKind{
	{"new_port", "PORT_OPENED", "New open port"},
	{"new_ip", "IP_ADDRESS_CHANGED", "New IP address"},
	{"new_vulnerability", "VULNERABILITY_FOUND", "New vulnerability"},
	{"http_status", "HTTP_STATUS_CHANGED", "HTTP status changed"},
	{"new_subdomain", "ASSET_DISCOVERED", "New subdomain"},
}

// IsAlertType reports whether events of this type are alerts.
func IsAlertType(t string) bool {
	for _, k := range AlertKinds {
		if k.Type == t {
			return true
		}
	}
	return false
}

// AllEventTypes is every type an event can have.
var AllEventTypes = append(append([]string{}, VulnEventTypes...), EventTypes...)

// VulnSeverities are the choices for a channel's vulnerability threshold.
var VulnSeverities = []string{"off", "info", "low", "medium", "high", "critical"}

// ValidVulnSeverity reports whether s is "off" or a known severity.
func ValidVulnSeverity(s string) bool { return s == "off" || ValidSeverity(s) }

// DefaultEventTypes is what a channel reports when it selects nothing explicitly.
var DefaultEventTypes = []string{"ASSET_DISCOVERED", "ASSET_REDISCOVERED", "ASSET_INACTIVE", "DNS_RECORD_ADDED",
	"DNS_RECORD_REMOVED", "IP_ADDRESS_CHANGED", "PORT_OPENED", "PORT_CLOSED", "HTTP_STATUS_CHANGED", "VHOST_FOUND", "SCAN_FAILED", "TOOL_FAILED"}

var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Severities in ascending order.
var Severities = []string{"info", "low", "medium", "high", "critical"}

// ValidSeverity reports whether s is a known severity.
func ValidSeverity(s string) bool { _, ok := severityRank[s]; return ok }

// ValidEventType reports whether t is a known event type.
func ValidEventType(t string) bool {
	for _, e := range EventTypes {
		if e == t {
			return true
		}
	}
	return false
}

// Matches applies a channel's filters to one event.
func Matches(channelTypes []string, minSeverity, vulnMinSeverity, eventType, severity string) bool {
	if strings.HasPrefix(eventType, "VULNERABILITY_") {
		return vulnMinSeverity != "off" && severityRank[severity] >= severityRank[vulnMinSeverity]
	}
	if severityRank[severity] < severityRank[minSeverity] {
		return false
	}
	types := channelTypes
	if len(types) == 0 {
		types = DefaultEventTypes
	}
	for _, t := range types {
		if t == eventType {
			return true
		}
	}
	return false
}

var typeTitles = map[string]string{
	"ASSET_DISCOVERED": "New assets", "ASSET_REDISCOVERED": "Assets active again", "ASSET_VERIFIED": "Assets verified",
	"ASSET_INACTIVE": "Assets no longer active", "DNS_RECORD_ADDED": "DNS records added", "DNS_RECORD_REMOVED": "DNS records removed",
	"IP_ADDRESS_CHANGED": "IP address changes", "PORT_OPENED": "Ports opened", "PORT_CLOSED": "Ports closed",
	"VULNERABILITY_FOUND": "Vulnerabilities found", "VULNERABILITY_RESOLVED": "Vulnerabilities no longer found",
	"VHOST_FOUND": "Virtual hosts found",
	"HTTP_STATUS_CHANGED": "HTTP status changes", "SCAN_COMPLETED": "Scan", "SCAN_FAILED": "Scan failures", "TOOL_FAILED": "Tool failures",
}

const (
	maxDigestLines  = 30
	maxReportLines  = 6
	nucleiNotCheckd = "  Nuclei: not checked (no web server answered, or the check did not finish)"
)

// HostReport is what the vulnerability check found on one host in this scan.
type HostReport struct {
	// Off: the project does not run Nuclei at all (not ticked in its tools).
	Off      bool
	Checked  bool
	Findings []string // most severe first
}

// ScanDigest renders one plain-text message for all matching events of a scan. Only event summaries
// are included: no credentials, no raw tool output. reports holds the vulnerability check's result
// for newly discovered hosts (nil or empty when the project does not run it): each new host is
// announced together with its report, and those findings are not listed a second time.
func ScanDigest(project, scanState string, at time.Time, events []db.ListEventsRow, reports map[uuid.UUID]HostReport) string {
	withReport := map[uuid.UUID]bool{}
	for _, e := range events {
		if e.Type == "ASSET_DISCOVERED" && e.AssetID != nil {
			if _, ok := reports[*e.AssetID]; ok {
				withReport[*e.AssetID] = true
			}
		}
	}
	groups := map[string][]db.ListEventsRow{}
	total := 0
	for i := len(events) - 1; i >= 0; i-- { // events arrive newest first
		e := events[i]
		if e.Type == "VULNERABILITY_FOUND" && e.AssetID != nil && withReport[*e.AssetID] {
			continue
		}
		groups[e.Type] = append(groups[e.Type], e)
		total++
	}
	noun := "changes"
	if total == 1 {
		noun = "change"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "WATCHTOWER | %d %s in %s\n", total, noun, project)
	fmt.Fprintf(&b, "Scan finished %s UTC (%s)\n", at.Format("2006-01-02 15:04"), strings.ToLower(strings.ReplaceAll(scanState, "_", " ")))
	// Alerts come first, under their own heading; everything else follows.
	var order []string
	alerts, others := 0, 0
	for _, k := range AlertKinds {
		order = append(order, k.Type)
		alerts += len(groups[k.Type])
	}
	for _, t := range AllEventTypes {
		if !IsAlertType(t) {
			order = append(order, t)
			others += len(groups[t])
		}
	}
	if alerts > 0 {
		fmt.Fprintf(&b, "\n🚨 ALERTS (%d)\n", alerts)
	}
	lines := 0
	otherHeading := alerts > 0 && others > 0
	for _, t := range order {
		items := groups[t]
		if len(items) == 0 {
			continue
		}
		if otherHeading && !IsAlertType(t) {
			fmt.Fprintf(&b, "\nOTHER CHANGES (%d)\n", others)
			otherHeading = false
		}
		fmt.Fprintf(&b, "\n%s (%d)\n", typeTitles[t], len(items))
		for i, e := range items {
			if lines >= maxDigestLines {
				fmt.Fprintf(&b, "- … and %d more\n", len(items)-i)
				break
			}
			b.WriteString("- " + e.Summary)
			if strings.HasPrefix(t, "VULNERABILITY_") && e.AssetValue != "" && !strings.Contains(e.Summary, e.AssetValue) {
				b.WriteString(" (" + e.AssetValue + ")")
			}
			b.WriteString("\n")
			lines++
			if t != "ASSET_DISCOVERED" || e.AssetID == nil {
				continue
			}
			rep, ok := reports[*e.AssetID]
			switch {
			case !ok:
			case len(rep.Findings) > 0:
				fmt.Fprintf(&b, "  Nuclei: %d finding(s)\n", len(rep.Findings))
				for j, f := range rep.Findings {
					if j >= maxReportLines {
						fmt.Fprintf(&b, "    … and %d more\n", len(rep.Findings)-j)
						break
					}
					b.WriteString("    " + f + "\n")
				}
			case rep.Checked:
				b.WriteString("  Nuclei: no findings\n")
			case rep.Off:
				b.WriteString("  Nuclei: not run (it is not ticked in this project's tools)\n")
			default:
				b.WriteString(nucleiNotCheckd + "\n")
			}
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// TestMessage is the body of a test notification. It contains no real data.
func TestMessage(channelName string, at time.Time) string {
	return fmt.Sprintf("WATCHTOWER | Test notification\nChannel: %s\nSent: %s UTC\nIf you can read this, the channel works.", channelName, at.Format("2006-01-02 15:04:05"))
}

// Settings are deployment-level notification settings.
type Settings struct {
	Policy          *Policy
	TelegramAPIBase string
	Timeout         time.Duration
}

// ValidateDestination checks a user-supplied destination before it is stored.
func ValidateDestination(kind, secret string, config map[string]any, allowHTTP bool) map[string]string {
	errs := map[string]string{}
	switch kind {
	case "mattermost", "webhook":
		u, err := url.Parse(strings.TrimSpace(secret))
		switch {
		case err != nil || u.Host == "" || u.Hostname() == "":
			errs["secret"] = "Enter the full webhook URL."
		case u.User != nil:
			errs["secret"] = "The URL must not contain a user name or password."
		case u.Scheme != "https" && !(allowHTTP && u.Scheme == "http"):
			errs["secret"] = "The URL must start with https://."
		case len(secret) > 2000:
			errs["secret"] = "The URL is too long."
		}
	case "telegram":
		if !telegramTokenOK(strings.TrimSpace(secret)) {
			errs["secret"] = "Enter the bot token from @BotFather (digits, a colon, then letters, digits, - or _)."
		}
		chat, _ := config["chat_id"].(string)
		subscribers, _ := config["subscribers"].(bool)
		switch {
		case chat == "" && subscribers:
			// The channel sends to the people who start the bot; a fixed chat is optional.
		case chat == "":
			errs["chat_id"] = "Enter a chat ID, or let the channel send to everyone who starts the bot."
		case !telegramChatOK(chat):
			errs["chat_id"] = "Enter a numeric chat ID (it may start with -) or a public channel name starting with @."
		}
	default:
		errs["kind"] = "Choose Mattermost, Telegram or webhook."
	}
	return errs
}

func telegramTokenOK(t string) bool {
	i := strings.IndexByte(t, ':')
	if i < 5 || i > 15 || len(t) < 30 || len(t) > 100 {
		return false
	}
	for _, c := range t[:i] {
		if c < '0' || c > '9' {
			return false
		}
	}
	for _, c := range t[i+1:] {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func telegramChatOK(c string) bool {
	if c == "" || len(c) > 64 {
		return false
	}
	if c[0] == '@' {
		for _, r := range c[1:] {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
				return false
			}
		}
		return len(c) > 4
	}
	digits := strings.TrimPrefix(c, "-")
	if digits == "" {
		return false
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Result of one delivery attempt.
type Result struct {
	StatusCode int
	// Retry is false when trying again cannot help (bad token, blocked destination, 4xx).
	Retry bool
}

// telegramSplitAt is where a plain-text Telegram message is split: a margin below Telegram's limit of
// 4096, which it counts in UTF-16 units (an emoji counts as two).
const telegramSplitAt = 3900

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// SplitTelegramText cuts a plain-text message into parts Telegram accepts. It cuts between lines; a
// single line that is too long by itself is cut between characters. A message that fits is returned
// as it is.
func SplitTelegramText(body string) []string {
	if utf16Len(body) <= telegramSplitAt {
		return []string{body}
	}
	var parts []string
	var cur strings.Builder
	curLen := 0
	flush := func() {
		if s := strings.Trim(cur.String(), "\n"); s != "" {
			parts = append(parts, s)
		}
		cur.Reset()
		curLen = 0
	}
	for _, line := range strings.Split(body, "\n") {
		n := utf16Len(line) + 1
		if n > telegramSplitAt { // one very long line: cut it between characters
			flush()
			for _, r := range line {
				w := 1
				if r > 0xFFFF {
					w = 2
				}
				if curLen+w > telegramSplitAt {
					flush()
				}
				cur.WriteRune(r)
				curLen += w
			}
			flush()
			continue
		}
		if curLen+n > telegramSplitAt {
			flush()
		}
		cur.WriteString(line)
		cur.WriteByte('\n')
		curLen += n
	}
	flush()
	return parts
}

// TelegramRecipientGone reports whether a refused message means the recipient can no longer be
// reached (they blocked the bot, the chat is gone), as opposed to something being wrong with the
// message itself. Only the former may take a recipient off a channel's list.
func TelegramRecipientGone(statusCode int, errText string) bool {
	if statusCode == 403 {
		return true
	}
	if statusCode != 400 {
		return false
	}
	t := strings.ToLower(errText)
	for _, sign := range []string{"chat not found", "user is deactivated", "bot was kicked", "bot was blocked", "peer_id_invalid", "group chat was upgraded", "chat was deleted", "have no rights to send"} {
		if strings.Contains(t, sign) {
			return true
		}
	}
	return false
}

// Send delivers body to a channel. secret is the decrypted webhook URL or bot token. The returned
// error text never contains the secret.
func Send(ctx context.Context, s Settings, kind, secret string, config map[string]any, body string) (Result, error) {
	// Telegram refuses a message over its length limit outright. A plain-text message that is too
	// long (a digest of a scan with many changes) goes out as several messages instead.
	if kind == "telegram" {
		if mode, _ := config["parse_mode"].(string); mode == "" {
			if parts := SplitTelegramText(body); len(parts) > 1 {
				var res Result
				var err error
				for i, part := range parts {
					if i > 0 {
						select {
						case <-ctx.Done():
							return res, ctx.Err()
						case <-time.After(300 * time.Millisecond): // keep them in order
						}
					}
					if res, err = Send(ctx, s, kind, secret, config, part); err != nil {
						return res, err
					}
				}
				return res, nil
			}
		}
	}
	var endpoint string
	var payload any
	switch kind {
	case "mattermost":
		endpoint, payload = secret, map[string]any{"text": "```\n" + body + "\n```", "username": "Watchtower"}
	case "webhook":
		endpoint, payload = secret, map[string]any{"source": "watchtower", "text": body, "sent_at": time.Now().UTC().Format(time.RFC3339)}
	case "telegram":
		chat, _ := config["chat_id"].(string)
		endpoint = strings.TrimRight(s.TelegramAPIBase, "/") + "/bot" + secret + "/sendMessage"
		msg := map[string]any{"chat_id": chat, "text": body, "disable_web_page_preview": true}
		// Asset cards are HTML with a button; both are set by the worker, never by a user.
		if mode, _ := config["parse_mode"].(string); mode != "" {
			msg["parse_mode"] = mode
		}
		if kb, ok := config["reply_markup"]; ok && kb != nil {
			msg["reply_markup"] = kb
		}
		payload = msg
	default:
		return Result{}, errors.New("unknown channel kind")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return Result{}, errors.New("the destination URL is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Watchtower-Notifier")
	resp, err := s.Policy.Client(s.Timeout).Do(req)
	if err != nil {
		var blocked *BlockedError
		if errors.As(err, &blocked) {
			return Result{Retry: false}, blocked
		}
		// *url.Error embeds the full URL, which may contain a token: report only the cause.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return Result{Retry: true}, fmt.Errorf("request failed: %s", scrub(err.Error(), secret))
	}
	defer resp.Body.Close()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	res := Result{StatusCode: resp.StatusCode}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return res, nil
	}
	res.Retry = resp.StatusCode == 429 || resp.StatusCode >= 500
	msg := fmt.Sprintf("destination answered HTTP %d", resp.StatusCode)
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		msg += " (redirects are not followed)"
	}
	if kind == "telegram" {
		var tg struct {
			Description string `json:"description"`
		}
		if json.Unmarshal(snippet, &tg) == nil && tg.Description != "" {
			msg += ": " + scrub(tg.Description, secret)
		}
	}
	return res, errors.New(msg)
}

func scrub(s, secret string) string {
	if secret != "" {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// Backoff returns the delay before retry number attempt (1-based): 30 s, 1 m, 2 m, 4 m, …, capped at 30 m.
func Backoff(attempt int) time.Duration {
	d := 30 * time.Second << min(max(attempt-1, 0), 6)
	if d > 30*time.Minute {
		d = 30 * time.Minute
	}
	return d
}

// SortedTypes returns a validated, de-duplicated copy of event types.
func SortedTypes(in []string) ([]string, bool) {
	seen := map[string]bool{}
	out := []string{}
	for _, t := range in {
		if !ValidEventType(t) {
			return nil, false
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out, true
}
