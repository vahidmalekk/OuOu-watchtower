package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSplitTelegramText(t *testing.T) {
	if got := SplitTelegramText("short"); len(got) != 1 || got[0] != "short" {
		t.Fatalf("a message that fits is left alone: %q", got)
	}
	var b strings.Builder
	for i := 0; i < 400; i++ {
		b.WriteString("- New subdomain host-with-a-fairly-long-name.example.com — found by somewhere 🆕\n")
	}
	long := b.String()
	parts := SplitTelegramText(long)
	if len(parts) < 2 {
		t.Fatalf("a long message was not split: %d part(s)", len(parts))
	}
	for i, p := range parts {
		if n := utf16Len(p); n > 4096 {
			t.Errorf("part %d has %d UTF-16 units; Telegram allows 4096", i, n)
		}
		if strings.HasPrefix(p, "\n") || strings.HasSuffix(p, "\n") || !strings.HasPrefix(p, "- New subdomain") || !strings.HasSuffix(p, "🆕") {
			t.Errorf("part %d is not made of whole lines: %q … %q", i, p[:20], p[len(p)-20:])
		}
	}
	if strings.Join(parts, "\n")+"\n" != long {
		t.Error("the parts together are not the message")
	}
	// One line longer than a message is cut between characters, never inside one.
	one := strings.Repeat("🕵", 5000)
	for i, p := range SplitTelegramText(one) {
		if utf16Len(p) > 4096 || strings.ContainsRune(p, '�') {
			t.Errorf("part %d of a single long line: %d units", i, utf16Len(p))
		}
	}
	if strings.Join(SplitTelegramText(one), "") != one {
		t.Error("a long line lost characters")
	}
}

func TestTelegramRecipientGone(t *testing.T) {
	for _, tc := range []struct {
		code int
		text string
		gone bool
	}{
		{403, "destination answered HTTP 403: Forbidden: bot was blocked by the user", true},
		{400, "destination answered HTTP 400: Bad Request: chat not found", true},
		{400, "destination answered HTTP 400: Bad Request: message is too long", false},
		{400, "destination answered HTTP 400: Bad Request: can't parse entities", false},
		{429, "destination answered HTTP 429: Too Many Requests", false},
		{500, "destination answered HTTP 500", false},
	} {
		if got := TelegramRecipientGone(tc.code, tc.text); got != tc.gone {
			t.Errorf("%d %q: gone=%v, want %v", tc.code, tc.text, got, tc.gone)
		}
	}
}

// A plain-text message over the limit goes out as several messages, in order; an HTML card is never split.
func TestSendSplitsLongTelegramMessages(t *testing.T) {
	var mu sync.Mutex
	var texts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		text, _ := m["text"].(string)
		mu.Lock()
		texts = append(texts, text)
		mu.Unlock()
		if utf16Len(text) > 4096 {
			w.WriteHeader(400)
			io.WriteString(w, `{"ok":false,"error_code":400,"description":"Bad Request: message is too long"}`)
			return
		}
		io.WriteString(w, `{"ok":true,"result":{"message_id":1}}`)
	}))
	defer srv.Close()
	s := Settings{Policy: &Policy{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, AllowHTTP: true}, TelegramAPIBase: srv.URL, Timeout: 3 * time.Second}
	long := strings.Repeat("- a line of the digest that is reasonably long, as real ones are\n", 300)
	if _, err := Send(context.Background(), s, "telegram", "123456:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", map[string]any{"chat_id": "-1"}, long); err != nil {
		t.Fatalf("a long digest must be delivered: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(texts) < 2 || strings.Join(texts, "\n")+"\n" != long {
		t.Errorf("%d message(s) sent; together they must be the digest", len(texts))
	}
}
