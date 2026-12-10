package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// fakeTelegram behaves like the parts of the Bot API the worker uses: an update feed confirmed by
// offset, getMe, and sendMessage that can refuse individual chats.
type fakeTelegram struct {
	mu       sync.Mutex
	next     int64
	updates  []map[string]any
	sent     []tgSent
	cards    []map[string]any // sendMessage calls that carried buttons
	edits    []map[string]any // editMessageText calls
	answers  []map[string]any // answerCallbackQuery calls
	photos   []map[string]any // sendPhoto calls
	captions []map[string]any // editMessageCaption calls
	blocked  map[string]bool // chats that blocked the bot: 403
	failOnce map[string]bool // chats whose next message fails with 502
	offsets  []int64
	first    string // token of the bot that owns updates queued without "for"
}

type tgSent struct{ token, chat, text string }

func (f *fakeTelegram) push(u map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	u["update_id"] = f.next
	f.updates = append(f.updates, u)
}

func (f *fakeTelegram) text(chat int64, typ, username, first, text string) {
	f.push(map[string]any{"message": map[string]any{"chat": map[string]any{"id": chat, "type": typ, "username": username, "first_name": first, "title": first}, "text": text}})
}

func (f *fakeTelegram) to(chat string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, s := range f.sent {
		if s.chat == chat {
			out = append(out, s.text)
		}
	}
	return out
}

func (f *fakeTelegram) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/bot"), "/")
	if len(parts) != 2 {
		w.WriteHeader(404)
		return
	}
	token, method := parts[0], parts[1]
	f.mu.Lock()
	defer f.mu.Unlock()
	switch method {
	case "getMe":
		fmt.Fprint(w, `{"ok":true,"result":{"id":1,"is_bot":true,"username":"wt_test_bot"}}`)
	case "getUpdates":
		var in struct {
			Offset int64 `json:"offset"`
		}
		json.Unmarshal(body, &in)
		f.offsets = append(f.offsets, in.Offset)
		out := []map[string]any{}
		for _, u := range f.updates {
			// Each bot has its own feed: an update belongs to the bot named in "for", or to the first bot.
			owner, _ := u["for"].(string)
			if owner == "" {
				owner = f.first
			}
			if u["update_id"].(int64) >= in.Offset && owner == token {
				out = append(out, u)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": out})
	case "sendMessage":
		var in struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}
		json.Unmarshal(body, &in)
		switch {
		case f.blocked[in.ChatID]:
			w.WriteHeader(403)
			fmt.Fprint(w, `{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`)
		case f.failOnce[in.ChatID]:
			delete(f.failOnce, in.ChatID)
			w.WriteHeader(502)
		default:
			f.sent = append(f.sent, tgSent{token, in.ChatID, in.Text})
			raw := map[string]any{}
			json.Unmarshal(body, &raw)
			if raw["reply_markup"] != nil {
				f.cards = append(f.cards, raw)
			}
			fmt.Fprint(w, `{"ok":true,"result":{}}`)
		}
	case "sendPhoto":
		// Multipart: the fields are read back so that a test can see caption, buttons and picture.
		r.Body = io.NopCloser(bytes.NewReader(body))
		if err := r.ParseMultipartForm(8 << 20); err != nil {
			w.WriteHeader(400)
			return
		}
		raw := map[string]any{"chat_id": r.FormValue("chat_id"), "caption": r.FormValue("caption"), "parse_mode": r.FormValue("parse_mode"), "reply_markup": r.FormValue("reply_markup")}
		if file, _, err := r.FormFile("photo"); err == nil {
			b, _ := io.ReadAll(file)
			raw["photo"] = string(b)
		}
		f.photos = append(f.photos, raw)
		fmt.Fprint(w, `{"ok":true,"result":{}}`)
	case "editMessageCaption":
		raw := map[string]any{}
		json.Unmarshal(body, &raw)
		f.captions = append(f.captions, raw)
		fmt.Fprint(w, `{"ok":true,"result":true}`)
	case "editMessageText", "answerCallbackQuery":
		raw := map[string]any{}
		json.Unmarshal(body, &raw)
		if method == "editMessageText" {
			f.edits = append(f.edits, raw)
		} else {
			f.answers = append(f.answers, raw)
		}
		fmt.Fprint(w, `{"ok":true,"result":true}`)
	default:
		w.WriteHeader(404)
	}
}

func TestTelegramSubscribersAreCollectedApprovedAndNotified(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	old := telegramPollEvery
	telegramPollEvery = 200 * time.Millisecond
	defer func() { telegramPollEvery = old }()
	tg := &fakeTelegram{blocked: map[string]bool{}, failOnce: map[string]bool{}, first: "111111111:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	srv := httptest.NewServer(tg)
	defer srv.Close()
	e.cfg.Notify.TelegramAPIBase = srv.URL

	const tokenA, tokenB = "111111111:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "222222222:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	channel := func(name, token, config string) uuid.UUID {
		id := uuid.Must(uuid.NewV7())
		sealed, _ := e.box.Seal([]byte(token), "channel:"+id.String())
		if _, err := e.q.CreateChannel(ctx, db.CreateChannelParams{ID: id, Kind: "telegram", Name: name, Enabled: true, Config: []byte(config), Secret: sealed,
			EventTypes: []string{}, MinSeverity: "info", VulnMinSeverity: "medium"}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	status := func(ch uuid.UUID, chat int64) string {
		s, err := e.q.GetTelegramSubscriber(ctx, db.GetTelegramSubscriberParams{ChannelID: ch, ChatID: chat})
		if err != nil {
			return ""
		}
		return s.Status
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s\nlogs: %s", what, e.logs.String())
	}
	send := func(ch uuid.UUID, body string, attempts int, want string) db.NotificationDelivery {
		t.Helper()
		d, err := e.q.InsertTestDelivery(ctx, db.InsertTestDeliveryParams{ID: uuid.Must(uuid.NewV7()), ChannelID: ch, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		e.pool.Exec(ctx, `UPDATE notification_deliveries SET max_attempts = $2 WHERE id = $1`, d.ID, attempts)
		waitFor("delivery "+body+" "+want, func() bool { d, _ = e.q.GetDelivery(ctx, d.ID); return d.State == want })
		return d
	}
	recipients := func(d uuid.UUID) map[string]string {
		rows, _ := e.q.ListDeliveryRecipients(ctx, d)
		out := map[string]string{}
		for _, r := range rows {
			out[r.ChatID] = r.State
		}
		return out
	}

	// Channel A: a fixed chat plus subscribers who need approval.
	a := channel("A", tokenA, `{"chat_id":"-100500","subscribers":true}`)
	// A channel that takes no subscribers and sends no cards has no use for the bot's updates: never polled.
	plain := channel("plain", "333333333:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", `{"chat_id":"-7","asset_cards":false}`)
	e.start()

	tg.text(111, "private", "ada", "Ada", "/start")
	tg.text(222, "private", "", "Bob", "/start hello")
	tg.text(333, "private", "", "Eve", "just chatting") // never asked to subscribe
	tg.push(map[string]any{"my_chat_member": map[string]any{"chat": map[string]any{"id": int64(-300), "type": "group", "title": "SecOps group"}, "new_chat_member": map[string]any{"status": "member"}}})
	waitFor("three pending subscribers", func() bool { return status(a, 111) == "pending" && status(a, 222) == "pending" && status(a, -300) == "pending" })
	if status(a, 333) != "" {
		t.Error("someone who only wrote a message became a subscriber")
	}
	waitFor("replies", func() bool { return len(tg.to("111")) == 1 && len(tg.to("-300")) == 1 })
	if r := tg.to("111")[0]; !strings.Contains(r, "has to approve") || !strings.Contains(r, "Telegram ID of this chat: 111") {
		t.Errorf("reply to a pending subscriber: %q", r)
	}
	// The poll's own state is written after its updates were handled.
	waitFor("poll state recorded", func() bool { c, _ := e.q.GetChannel(ctx, a); return c.TgUpdateOffset == 5 })
	ch, _ := e.q.GetChannel(ctx, a)
	if ch.TgBotUsername != "wt_test_bot" || ch.TgUpdateOffset != 5 || ch.TgPolledAt == nil || ch.TgPollError != "" {
		t.Errorf("poll state: username=%q offset=%d error=%q", ch.TgBotUsername, ch.TgUpdateOffset, ch.TgPollError)
	}
	if p, _ := e.q.GetChannel(ctx, plain); p.TgPolledAt != nil {
		t.Error("a channel without subscribers and without cards was polled")
	}

	// Nobody is approved yet: only the configured chat receives.
	d1 := send(a, "first", 1, "DELIVERED")
	if got := recipients(d1.ID); len(got) != 1 || got["-100500"] != "DELIVERED" || len(tg.to("111")) != 1 {
		t.Errorf("pending subscribers must not receive anything: %v", got)
	}

	// Approve Ada and Bob; Bob has blocked the bot in the meantime.
	for _, id := range []int64{111, 222} {
		if _, err := e.q.SetTelegramSubscriberStatus(ctx, db.SetTelegramSubscriberStatusParams{Status: "active", ChannelID: a, ChatID: id}); err != nil {
			t.Fatal(err)
		}
	}
	tg.mu.Lock()
	tg.blocked["222"] = true
	tg.mu.Unlock()
	d2 := send(a, "second", 1, "DELIVERED")
	if got := recipients(d2.ID); len(got) != 3 || got["-100500"] != "DELIVERED" || got["111"] != "DELIVERED" || got["222"] != "FAILED" {
		t.Errorf("recipients of the second message: %v", got)
	}
	if status(a, 222) != "stopped" || status(a, 111) != "active" {
		t.Errorf("a chat that blocked the bot stops being a recipient: bob=%s ada=%s", status(a, 222), status(a, 111))
	}
	if s, _ := e.q.GetTelegramSubscriber(ctx, db.GetTelegramSubscriberParams{ChannelID: a, ChatID: 111}); s.LastDeliveredAt == nil {
		t.Error("last delivery time not recorded")
	}

	// A temporary failure for one recipient: the delivery is retried, and those who already have the
	// message do not get it twice.
	if _, err := e.q.SetTelegramSubscriberStatus(ctx, db.SetTelegramSubscriberStatusParams{Status: "active", ChannelID: a, ChatID: -300}); err != nil {
		t.Fatal(err)
	}
	tg.mu.Lock()
	tg.failOnce["-300"] = true
	tg.mu.Unlock()
	d3 := send(a, "third", 3, "FAILED")
	if !strings.Contains(d3.LastError, "Delivered to 2 of 3 recipients") || strings.Contains(d3.LastError, tokenA) {
		t.Errorf("partial delivery: %q", d3.LastError)
	}
	e.pool.Exec(ctx, `UPDATE notification_deliveries SET next_attempt_at = now() WHERE id = $1`, d3.ID)
	waitFor("retry delivered", func() bool { d, _ := e.q.GetDelivery(ctx, d3.ID); return d.State == "DELIVERED" })
	count := func(chat, text string) int {
		n := 0
		for _, m := range tg.to(chat) {
			if m == text {
				n++
			}
		}
		return n
	}
	if count("111", "third") != 1 || count("-100500", "third") != 1 || count("-300", "third") != 1 {
		t.Errorf("after the retry everyone must have the message exactly once: ada=%d chat=%d group=%d", count("111", "third"), count("-100500", "third"), count("-300", "third"))
	}

	// /stop ends it; /start afterwards needs approval again. An operator's removal survives /start.
	tg.text(111, "private", "ada", "Ada", "/stop")
	waitFor("ada stopped", func() bool { return status(a, 111) == "stopped" })
	tg.text(111, "private", "ada_l", "Ada L", "/start")
	waitFor("ada pending again", func() bool { return status(a, 111) == "pending" })
	if s, _ := e.q.GetTelegramSubscriber(ctx, db.GetTelegramSubscriberParams{ChannelID: a, ChatID: 111}); s.Username != "ada_l" || s.DisplayName != "Ada L" {
		t.Errorf("name not refreshed: %+v", s)
	}
	e.q.SetTelegramSubscriberStatus(ctx, db.SetTelegramSubscriberStatusParams{Status: "removed", ChannelID: a, ChatID: -300})
	tg.text(-300, "group", "", "SecOps group", "/start@wt_test_bot")
	waitFor("reply to the removed group", func() bool {
		for _, m := range tg.to("-300") {
			if strings.Contains(m, "removed from the recipients") {
				return true
			}
		}
		return false
	})
	if status(a, -300) != "removed" {
		t.Errorf("removed chat came back: %s", status(a, -300))
	}
	// Blocking the bot is reported by Telegram as a membership change.
	e.q.SetTelegramSubscriberStatus(ctx, db.SetTelegramSubscriberStatusParams{Status: "active", ChannelID: a, ChatID: 111})
	tg.push(map[string]any{"my_chat_member": map[string]any{"chat": map[string]any{"id": int64(111), "type": "private", "first_name": "Ada"}, "new_chat_member": map[string]any{"status": "kicked"}}})
	waitFor("ada blocked the bot", func() bool { return status(a, 111) == "stopped" })

	// Channel B: no fixed chat, everyone who starts the bot receives immediately.
	b := channel("B", tokenB, `{"chat_id":"","subscribers":true,"auto_approve":true}`)
	if d := send(b, "nobody yet", 1, "DEAD"); !strings.Contains(d.LastError, "Nobody receives this channel yet") {
		t.Errorf("delivery without recipients: %q", d.LastError)
	}
	tg.push(map[string]any{"for": tokenB, "message": map[string]any{"chat": map[string]any{"id": int64(999), "type": "private", "first_name": "Zed"}, "text": "/start"}})
	waitFor("auto-approved subscriber", func() bool { return status(b, 999) == "active" })
	d5 := send(b, "to everyone", 1, "DELIVERED")
	if got := recipients(d5.ID); len(got) != 1 || got["999"] != "DELIVERED" || count("999", "to everyone") != 1 {
		t.Errorf("auto-approved delivery: %v", got)
	}
	tg.mu.Lock()
	for _, s := range tg.sent {
		if s.text == "to everyone" && s.token != tokenB {
			t.Error("a message went out through the wrong bot")
		}
	}
	// Updates are confirmed: later polls ask only for newer ones.
	last := tg.offsets[len(tg.offsets)-1]
	tg.mu.Unlock()
	if last < 2 {
		t.Errorf("offset never advanced: %d", last)
	}
	for _, secret := range []string{tokenA, tokenB, "AAAAAAAAAAAAAAAAAAAA"} {
		if strings.Contains(e.logs.String(), secret) {
			t.Error("a bot token appeared in the worker log")
		}
	}
}

func TestTelegramAssetCardsAndTheirDetailsButton(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	old := telegramPollEvery
	telegramPollEvery = 200 * time.Millisecond
	defer func() { telegramPollEvery = old }()
	const token = "111111111:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	tg := &fakeTelegram{blocked: map[string]bool{}, failOnce: map[string]bool{}, first: token}
	srv := httptest.NewServer(tg)
	defer srv.Close()
	e.cfg.Notify.TelegramAPIBase = srv.URL

	chID := uuid.Must(uuid.NewV7())
	sealed, _ := e.box.Seal([]byte(token), "channel:"+chID.String())
	if _, err := e.q.CreateChannel(ctx, db.CreateChannelParams{ID: chID, Kind: "telegram", Name: "cards", Enabled: true, Config: []byte(`{"chat_id":"-100500"}`),
		Secret: sealed, EventTypes: []string{}, MinSeverity: "info", VulnMinSeverity: "medium"}); err != nil {
		t.Fatal(err)
	}
	project := e.project("cards")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE projects SET max_intrusiveness = 3 WHERE id = $1`, project)
	host, other := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for id, name := range map[uuid.UUID]string{host: "api.w.test", other: "secret.w.test"} {
		exec(`INSERT INTO assets (id, project_id, type, value, root_domain, verification, scope_status) VALUES ($1,$2,'subdomain',$3,'w.test','verified','in_scope')`, id, project, name)
	}
	exec(`INSERT INTO host_profiles (asset_id, project_id, ips, cdn_checked, cdn_name, http_checked_at, http_up, http_status, http_title, tech, ports, vuln_status)
		VALUES ($1,$2,'{192.0.2.7}',true,'cloudflare',now(),true,200,'Hello <b>',  '{nginx}', '{443}', 'checked')`, host, project)
	exec(`INSERT INTO vulnerabilities (id, project_id, asset_id, template_id, matched_at, name, severity, endpoint)
		VALUES ($1,$2,$3,'git-config','https://api.w.test/.git/config','Git config exposed','medium','https://api.w.test')`, uuid.Must(uuid.NewV7()), project, host)
	exec(`INSERT INTO vulnerabilities (id, project_id, asset_id, template_id, matched_at, name, severity, endpoint)
		VALUES ($1,$2,$3,'top-secret','https://secret.w.test/x','Other host finding','critical','https://secret.w.test')`, uuid.Must(uuid.NewV7()), project, other)

	// The card as the scan would queue it.
	card := `🆕 <b>New subdomain</b>` + "\n" + `<code>api.w.test</code>`
	if n, err := e.q.InsertAssetDelivery(ctx, db.InsertAssetDeliveryParams{ID: uuid.Must(uuid.NewV7()), ChannelID: chID, ProjectID: &project,
		Body: card, AssetID: host, SendAt: time.Now()}); err != nil || n != 1 {
		t.Fatalf("queue card: %v %d", err, n)
	}
	_, stop := e.start()
	defer stop() // before the poll interval is restored above
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			tg.mu.Lock()
			ok := cond()
			tg.mu.Unlock()
			if ok {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s\nlogs: %s", what, e.logs.String())
	}
	waitFor("the card to be sent", func() bool { return len(tg.cards) == 1 })
	tg.mu.Lock()
	sent := tg.cards[0]
	tg.mu.Unlock()
	kb, _ := json.Marshal(sent["reply_markup"])
	// The buttons carry the ID of the delivery, so a press leads back to this very message.
	var delivery string
	if err := e.pool.QueryRow(ctx, `SELECT id::text FROM notification_deliveries WHERE kind='asset' AND asset_id=$1`, host).Scan(&delivery); err != nil {
		t.Fatal(err)
	}
	if sent["parse_mode"] != "HTML" || sent["chat_id"] != "-100500" || sent["text"] != card || !strings.Contains(string(kb), `"callback_data":"d:`+delivery+`"`) || !strings.Contains(string(kb), "Nuclei report") ||
		!strings.Contains(string(kb), `"callback_data":"n:`+delivery+`"`) || !strings.Contains(string(kb), "Nmap report") {
		t.Errorf("card as sent: %v", sent)
	}

	press := func(id string, chat int64, data string) {
		tg.push(map[string]any{"callback_query": map[string]any{"id": id, "data": data,
			"message": map[string]any{"message_id": int64(77), "chat": map[string]any{"id": chat, "type": "supergroup", "title": "SecOps"}}}})
	}
	// Details: the message is rewritten in place with the host's findings and a button to fold it again.
	press("cb1", -100500, "d:"+host.String())
	waitFor("the details", func() bool { return len(tg.edits) == 1 && len(tg.answers) == 1 })
	tg.mu.Lock()
	edit, answer := tg.edits[0], tg.answers[0]
	tg.mu.Unlock()
	text, _ := edit["text"].(string)
	kb, _ = json.Marshal(edit["reply_markup"])
	for _, want := range []string{"<code>api.w.test</code>", "192.0.2.7", "yes, cloudflare", "HTTP 200 · Hello &lt;b&gt;", "Vulnerabilities:</b> 1 (1 medium)",
		"Nuclei report", "🟠 <b>MEDIUM</b> · Git config exposed", "<code>git-config</code>", "https://api.w.test/.git/config"} {
		if !strings.Contains(text, want) {
			t.Errorf("details lack %q:\n%s", want, text)
		}
	}
	if edit["message_id"] != float64(77) || edit["chat_id"] != float64(-100500) || edit["parse_mode"] != "HTML" || !strings.Contains(string(kb), `"s:`+host.String()+`"`) {
		t.Errorf("edit call: %v", edit)
	}
	if strings.Contains(text, "Other host finding") || strings.Contains(text, "secret.w.test") {
		t.Errorf("details of one host must not show another host:\n%s", text)
	}
	if answer["callback_query_id"] != "cb1" || answer["text"] != nil {
		t.Errorf("answer: %v", answer)
	}
	// Hide: back to the short form.
	press("cb2", -100500, "s:"+host.String())
	waitFor("the short form", func() bool { return len(tg.edits) == 2 })
	tg.mu.Lock()
	text, _ = tg.edits[1]["text"].(string)
	kb, _ = json.Marshal(tg.edits[1]["reply_markup"])
	tg.mu.Unlock()
	if strings.Contains(text, "Nuclei report") || !strings.Contains(text, "api.w.test") || !strings.Contains(string(kb), `"d:`+host.String()+`"`) || !strings.Contains(string(kb), `"n:`+host.String()+`"`) {
		t.Errorf("folded card: %s %s", text, kb)
	}

	// The Nmap button of the card as sent: the message keeps its own text and the report is added under it.
	press("cb2n", -100500, "n:"+delivery)
	waitFor("the Nmap report", func() bool { return len(tg.edits) == 3 })
	tg.mu.Lock()
	text, _ = tg.edits[2]["text"].(string)
	kb, _ = json.Marshal(tg.edits[2]["reply_markup"])
	tg.mu.Unlock()
	if !strings.HasPrefix(text, card) || !strings.Contains(text, "Nmap report") || strings.Contains(text, "Nuclei report") ||
		!strings.Contains(string(kb), `"d:`+delivery+`"`) || !strings.Contains(string(kb), `"s:`+delivery+`"`) || strings.Contains(string(kb), `"n:`) {
		t.Errorf("Nmap report under the card: %s %s", text, kb)
	}

	// Refused, each with a neutral answer and no edit: another chat, a host this channel never got a
	// card for, and data that is not a card action.
	press("cb3", 4242, "d:"+host.String())
	press("cb4", -100500, "d:"+other.String())
	press("cb5", -100500, "d:not-an-id")
	press("cb6", -100500, "d:"+uuid.Must(uuid.NewV7()).String())
	waitFor("the refusals", func() bool { return len(tg.answers) == 7 })
	tg.mu.Lock()
	defer tg.mu.Unlock()
	if len(tg.edits) != 3 {
		t.Errorf("a refused press edited a message: %d edits", len(tg.edits))
	}
	for _, a := range tg.answers[3:] {
		if a["text"] != "These details are no longer available." {
			t.Errorf("refusal answer: %v", a)
		}
	}
	for _, m := range append(append([]map[string]any{}, tg.edits...), tg.answers...) {
		if raw, _ := json.Marshal(m); strings.Contains(string(raw), "top-secret") || strings.Contains(string(raw), "Other host finding") {
			t.Errorf("another host's finding was disclosed: %s", raw)
		}
	}
	if strings.Contains(e.logs.String(), token) {
		t.Error("the bot token appeared in the worker log")
	}
}

func TestTelegramCardCarriesTheScreenshot(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	old := telegramPollEvery
	telegramPollEvery = 200 * time.Millisecond
	defer func() { telegramPollEvery = old }()
	const token = "111111111:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	tg := &fakeTelegram{blocked: map[string]bool{}, failOnce: map[string]bool{}, first: token}
	srv := httptest.NewServer(tg)
	defer srv.Close()
	e.cfg.Notify.TelegramAPIBase = srv.URL
	chID := uuid.Must(uuid.NewV7())
	sealed, _ := e.box.Seal([]byte(token), "channel:"+chID.String())
	if _, err := e.q.CreateChannel(ctx, db.CreateChannelParams{ID: chID, Kind: "telegram", Name: "pics", Enabled: true, Config: []byte(`{"chat_id":"-100500"}`),
		Secret: sealed, EventTypes: []string{}, MinSeverity: "info", VulnMinSeverity: "medium"}); err != nil {
		t.Fatal(err)
	}
	project := e.project("pics")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE projects SET max_intrusiveness = 3 WHERE id = $1`, project)
	withPic, noPic := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for id, name := range map[uuid.UUID]string{withPic: "shop.w.test", noPic: "plain.w.test"} {
		exec(`INSERT INTO assets (id, project_id, type, value, root_domain, verification, scope_status) VALUES ($1,$2,'subdomain',$3,'w.test','verified','in_scope')`, id, project, name)
		exec(`INSERT INTO host_profiles (asset_id, project_id, ips, http_checked_at, http_up, http_status, vuln_status) VALUES ($1,$2,'{192.0.2.7}',now(),true,200,'checked')`, id, project)
	}
	picture := append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, []byte("jpeg-bytes-of-shop")...)
	exec(`INSERT INTO host_screenshots (asset_id, project_id, url, image, bytes, taken_at) VALUES ($1,$2,'https://shop.w.test',$3,$4,now())`, withPic, project, picture, len(picture))
	for i := 0; i < 14; i++ { // enough findings that the report cannot fit under a picture
		exec(`INSERT INTO vulnerabilities (id, project_id, asset_id, template_id, matched_at, name, severity, endpoint) VALUES ($1,$2,$3,$4,$5,$6,'medium','https://shop.w.test')`,
			uuid.Must(uuid.NewV7()), project, withPic, fmt.Sprintf("template-%02d", i), fmt.Sprintf("https://shop.w.test/path/%02d/some/long/location", i), fmt.Sprintf("Finding number %02d with a long name", i))
	}
	queue := func(asset uuid.UUID, body string) {
		if n, err := e.q.InsertAssetDelivery(ctx, db.InsertAssetDeliveryParams{ID: uuid.Must(uuid.NewV7()), ChannelID: chID, ProjectID: &project, Body: body, AssetID: asset, SendAt: time.Now()}); err != nil || n != 1 {
			t.Fatalf("queue card: %v %d", err, n)
		}
	}
	queue(withPic, "🆕 <b>New subdomain</b>\n<code>shop.w.test</code>")
	queue(noPic, "🆕 <b>New subdomain</b>\n<code>plain.w.test</code>")
	_, stop := e.start()
	defer stop()
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			tg.mu.Lock()
			ok := cond()
			tg.mu.Unlock()
			if ok {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s\nlogs: %s", what, e.logs.String())
	}
	// The host with a picture arrives as a photo with the card as its caption; the other as text.
	waitFor("both cards", func() bool { return len(tg.photos) == 1 && len(tg.cards) == 1 })
	tg.mu.Lock()
	photo, text := tg.photos[0], tg.cards[0]
	tg.mu.Unlock()
	if photo["photo"] != string(picture) || photo["chat_id"] != "-100500" || photo["parse_mode"] != "HTML" || !strings.Contains(photo["caption"].(string), "shop.w.test") ||
		!strings.Contains(photo["reply_markup"].(string), `"callback_data":"d:`) || strings.Contains(photo["reply_markup"].(string), withPic.String()) {
		t.Errorf("photo card: %v", photo)
	}
	if !strings.Contains(text["text"].(string), "plain.w.test") {
		t.Errorf("text card: %v", text)
	}
	press := func(id string, asset uuid.UUID, action string, withPhoto bool) {
		msg := map[string]any{"message_id": int64(91), "chat": map[string]any{"id": int64(-100500), "type": "supergroup", "title": "SecOps"}}
		if withPhoto {
			msg["photo"] = []any{map[string]any{"file_id": "x", "width": 1280, "height": 800}}
		}
		tg.push(map[string]any{"callback_query": map[string]any{"id": id, "data": action + ":" + asset.String(), "message": msg}})
	}
	// A photo card whose report is too long for a caption: the report comes as a reply to the card.
	press("p1", withPic, "d", true)
	waitFor("the report as a reply", func() bool { return len(tg.answers) == 1 })
	tg.mu.Lock()
	var reply string
	for _, s := range tg.sent {
		if strings.Contains(s.text, "Nuclei report") {
			reply = s.text
		}
	}
	nCaptions, nEdits := len(tg.captions), len(tg.edits)
	tg.mu.Unlock()
	if !strings.Contains(reply, "Finding number 00") || nCaptions != 0 || nEdits != 0 {
		t.Errorf("long report on a photo card: reply=%q captions=%d edits=%d", reply, nCaptions, nEdits)
	}
	// A photo card whose text fits: the caption is rewritten in place (here: folding back).
	press("p2", withPic, "s", true)
	waitFor("the caption edit", func() bool { return len(tg.captions) == 1 && len(tg.answers) == 2 })
	tg.mu.Lock()
	defer tg.mu.Unlock()
	cap0 := tg.captions[0]
	kb, _ := json.Marshal(cap0["reply_markup"])
	if c, _ := cap0["caption"].(string); !strings.Contains(c, "shop.w.test") || strings.Contains(c, "Nuclei report") || cap0["message_id"] != float64(91) || !strings.Contains(string(kb), `"d:`+withPic.String()+`"`) {
		t.Errorf("caption edit: %v", cap0)
	}
	if len(tg.edits) != 0 {
		t.Errorf("a picture's text must be edited as a caption, not as message text: %d", len(tg.edits))
	}
}
