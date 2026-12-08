package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestTelegramCommand(t *testing.T) {
	for in, want := range map[string]string{
		"/start": "start", " /START  ": "start", "/start abc": "start", "/stop@watchtower_bot": "stop", "/id\nmore": "id",
		"start": "", "": "", "/": "", "/@bot": "", "/sta rt": "sta", "/st-art": "", "hello /start": "", "/" + strings.Repeat("a", 40): "",
	} {
		if got := TelegramCommand(in); got != want {
			t.Errorf("TelegramCommand(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTelegramGetUpdatesParsesAndCleansUntrustedText(t *testing.T) {
	const token = "123456789:TESTtestTESTtestTESTtestTESTtestTES"
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/bot" + token + "/getUpdates":
			json.Unmarshal(b, &gotBody)
			w.Write([]byte(`{"ok":true,"result":[
			 {"update_id":10,"message":{"chat":{"id":4242,"type":"private","username":"ada","first_name":"Ada‮","last_name":"Lovelace\u0007"},"text":"/start"}},
			 {"update_id":11,"message":{"chat":{"id":-1005,"type":"supergroup","title":"SecOps"},"text":"hello"}},
			 {"update_id":12,"my_chat_member":{"chat":{"id":4242,"type":"private","first_name":"Ada"},"new_chat_member":{"status":"kicked"}}},
			 {"update_id":13,"edited_message":{"chat":{"id":1,"type":"private"},"text":"/start"}},
			 {"update_id":14,"my_chat_member":{"chat":{"id":7,"type":"group","title":"` + strings.Repeat("x", 300) + `"},"new_chat_member":{"status":"owner-of-everything"}}}
			]}`))
		case "/bot" + token + "/getMe":
			w.Write([]byte(`{"ok":true,"result":{"id":123456789,"is_bot":true,"username":"watchtower_lab_bot"}}`))
		case "/botCONFLICT/getUpdates":
			w.WriteHeader(409)
			w.Write([]byte(`{"ok":false,"error_code":409,"description":"Conflict: terminated by other getUpdates request; token CONFLICT"}`))
		case "/botHTML/getUpdates":
			w.WriteHeader(502)
			w.Write([]byte("<html>bad gateway</html>"))
		case "/botHUGE/getUpdates":
			w.Write([]byte(`{"ok":true,"result":[` + strings.Repeat(" ", maxTelegramReply) + `]}`))
		case "/botSHAPE/getUpdates":
			w.Write([]byte(`{"ok":true,"result":{"not":"a list"}}`))
		}
	}))
	defer srv.Close()
	s := Settings{Policy: &Policy{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, AllowHTTP: true}, TelegramAPIBase: srv.URL, Timeout: 3 * time.Second}
	ctx := context.Background()

	ups, err := TelegramGetUpdates(ctx, s, token, 10)
	if err != nil {
		t.Fatal(err)
	}
	if gotBody["offset"] != float64(10) || gotBody["timeout"] != float64(0) {
		t.Errorf("request: %v", gotBody)
	}
	if len(ups) != 5 {
		t.Fatalf("every update must be returned so that its ID is confirmed: %+v", ups)
	}
	// Direction-override and control characters are dropped from names.
	if u := ups[0]; u.ID != 10 || u.Command != "start" || u.Chat.ID != 4242 || u.Chat.Type != "private" || u.Chat.Username != "ada" || u.Chat.DisplayName != "Ada Lovelace" {
		t.Errorf("start: %+v", u)
	}
	if u := ups[1]; u.Command != "" || u.Chat.ID != -1005 || u.Chat.DisplayName != "SecOps" || u.Membership != "" {
		t.Errorf("group text: %+v", u)
	}
	if u := ups[2]; u.Membership != "kicked" || u.Chat.ID != 4242 {
		t.Errorf("blocked: %+v", u)
	}
	// An update type that was not asked for carries nothing to act on.
	if u := ups[3]; u.ID != 13 || u.Command != "" || u.Membership != "" || u.Chat.ID != 0 {
		t.Errorf("unknown update: %+v", u)
	}
	if u := ups[4]; u.Membership != "" || len([]rune(u.Chat.DisplayName)) != 128 {
		t.Errorf("unknown status and long title: %q %d", u.Membership, len([]rune(u.Chat.DisplayName)))
	}
	if name, err := TelegramBotUsername(ctx, s, token); err != nil || name != "watchtower_lab_bot" {
		t.Errorf("getMe: %q %v", name, err)
	}

	_, err = TelegramGetUpdates(ctx, s, "CONFLICT", 0)
	var te *TelegramError
	if !errors.As(err, &te) || te.Status != 409 || !te.Permanent() || strings.Contains(err.Error(), "CONFLICT") || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Errorf("conflict: %v", err)
	}
	if _, err = TelegramGetUpdates(ctx, s, "HTML", 0); !errors.As(err, &te) || te.Status != 502 || te.Permanent() {
		t.Errorf("bad gateway: %v", err)
	}
	if _, err = TelegramGetUpdates(ctx, s, "HUGE", 0); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("oversized answer: %v", err)
	}
	if _, err = TelegramGetUpdates(ctx, s, "SHAPE", 0); err == nil {
		t.Error("an answer of the wrong shape was accepted")
	}
	// The outbound policy applies to reading updates exactly as to sending.
	strict := Settings{Policy: &Policy{}, TelegramAPIBase: srv.URL, Timeout: 3 * time.Second}
	var blocked *BlockedError
	if _, err = TelegramGetUpdates(ctx, strict, token, 0); !errors.As(err, &blocked) {
		t.Errorf("loopback over http must be refused by the default policy: %v", err)
	}
}
