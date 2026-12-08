package worker

import (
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
			fmt.Fprint(w, `{"ok":true,"result":{}}`)
		}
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
	// A channel that does not take subscribers is never polled.
	plain := channel("plain", "333333333:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", `{"chat_id":"-7"}`)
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
		t.Error("a channel without subscribers was polled")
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
