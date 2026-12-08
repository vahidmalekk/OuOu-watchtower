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
	"strings"
	"unicode"
)

// Reading a bot's updates. A bot cannot ask Telegram who its users are; it only learns about a person
// when that person writes to it. Everything Telegram returns here is untrusted text typed by strangers.

// TelegramChat is the chat an update came from. For a private chat, ID is the person's user ID.
type TelegramChat struct {
	ID          int64
	Type        string // private, group, supergroup, channel
	Username    string // without the @; may be empty
	DisplayName string // a person's name or a group's title
}

// TelegramUpdate is the part of a bot update Watchtower acts on.
type TelegramUpdate struct {
	ID   int64
	Chat TelegramChat
	// Command is the lower-case bot command without the slash ("start", "stop", …); empty for other text.
	Command string
	// Membership is set when the bot's own membership of the chat changed: "member", "administrator",
	// "kicked" (a person blocked the bot, or a group removed it), "left".
	Membership string
}

// TelegramError is an answer from Telegram that is not a success.
type TelegramError struct {
	Status      int
	Description string
}

func (e *TelegramError) Error() string {
	msg := fmt.Sprintf("Telegram answered HTTP %d", e.Status)
	if e.Description != "" {
		msg += ": " + e.Description
	}
	return msg
}

// Permanent reports whether repeating the same call cannot succeed without someone changing something:
// a wrong or revoked token (401, 404) or another program reading this bot's updates (409).
func (e *TelegramError) Permanent() bool { return e.Status == 401 || e.Status == 404 || e.Status == 409 }

const maxTelegramReply = 1 << 20

// telegramCall posts one Bot API method through the outbound network policy. Error texts never contain
// the token.
func telegramCall(ctx context.Context, s Settings, token, method string, payload, result any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	endpoint := strings.TrimRight(s.TelegramAPIBase, "/") + "/bot" + token + "/" + method
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return errors.New("the Telegram API address is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Watchtower-Notifier")
	resp, err := s.Policy.Client(s.Timeout).Do(req)
	if err != nil {
		var blocked *BlockedError
		if errors.As(err, &blocked) {
			return blocked
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("request failed: %s", scrub(err.Error(), token))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTelegramReply+1))
	if err != nil {
		return fmt.Errorf("reading the answer failed: %s", scrub(err.Error(), token))
	}
	if len(body) > maxTelegramReply {
		return errors.New("the answer from Telegram is too large")
	}
	var env struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return &TelegramError{Status: resp.StatusCode}
		}
		return errors.New("the answer from Telegram is not valid JSON")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 || !env.OK {
		return &TelegramError{Status: resp.StatusCode, Description: scrub(cleanText(env.Description, 200), token)}
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(env.Result, result); err != nil {
		return errors.New("the answer from Telegram has an unexpected shape")
	}
	return nil
}

// TelegramBotUsername asks Telegram which bot the token belongs to.
func TelegramBotUsername(ctx context.Context, s Settings, token string) (string, error) {
	var me struct {
		Username string `json:"username"`
	}
	if err := telegramCall(ctx, s, token, "getMe", map[string]any{}, &me); err != nil {
		return "", err
	}
	return cleanText(me.Username, 64), nil
}

type tgChat struct {
	ID        int64  `json:"id"`
	Type      string `json:"type"`
	Title     string `json:"title"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
}

func (c tgChat) chat() TelegramChat {
	name := c.Title
	if c.Type == "private" || name == "" {
		name = strings.TrimSpace(c.FirstName + " " + c.LastName)
	}
	return TelegramChat{ID: c.ID, Type: c.Type, Username: cleanText(c.Username, 64), DisplayName: cleanText(name, 128)}
}

// TelegramGetUpdates returns the updates with an ID of at least offset (at most 100), without waiting.
// Calling it with offset = last ID + 1 confirms the earlier ones to Telegram.
func TelegramGetUpdates(ctx context.Context, s Settings, token string, offset int64) ([]TelegramUpdate, error) {
	var raw []struct {
		UpdateID int64 `json:"update_id"`
		Message  *struct {
			Chat tgChat `json:"chat"`
			Text string `json:"text"`
		} `json:"message"`
		MyChatMember *struct {
			Chat          tgChat `json:"chat"`
			NewChatMember struct {
				Status string `json:"status"`
			} `json:"new_chat_member"`
		} `json:"my_chat_member"`
	}
	payload := map[string]any{"offset": offset, "limit": 100, "timeout": 0, "allowed_updates": []string{"message", "my_chat_member"}}
	if err := telegramCall(ctx, s, token, "getUpdates", payload, &raw); err != nil {
		return nil, err
	}
	out := make([]TelegramUpdate, 0, len(raw))
	for _, u := range raw {
		up := TelegramUpdate{ID: u.UpdateID}
		switch {
		case u.Message != nil:
			up.Chat, up.Command = u.Message.Chat.chat(), TelegramCommand(u.Message.Text)
		case u.MyChatMember != nil:
			up.Chat = u.MyChatMember.Chat.chat()
			switch st := u.MyChatMember.NewChatMember.Status; st {
			case "member", "administrator", "kicked", "left":
				up.Membership = st
			}
		}
		// The update is returned even when nothing in it is usable, so that its ID is confirmed.
		out = append(out, up)
	}
	return out, nil
}

// ValidTelegramChatType reports whether t is a chat type Watchtower stores.
func ValidTelegramChatType(t string) bool {
	return t == "private" || t == "group" || t == "supergroup" || t == "channel"
}

// TelegramCommand extracts a bot command from a message: "/start", "/start payload" and
// "/start@some_bot" all give "start". Anything else gives "".
func TelegramCommand(text string) string {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "/") {
		return ""
	}
	word := text[1:]
	if i := strings.IndexAny(word, " \t\r\n"); i >= 0 {
		word = word[:i]
	}
	if i := strings.IndexByte(word, '@'); i >= 0 {
		word = word[:i]
	}
	if word == "" || len(word) > 32 {
		return ""
	}
	for _, r := range word {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return ""
		}
	}
	return strings.ToLower(word)
}

// cleanText makes text from Telegram safe to store and show: no control or invisible formatting
// characters (which could reorder or hide text in a list), bounded length.
func cleanText(s string, maxRunes int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxRunes {
			break
		}
		if r == unicode.ReplacementChar || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}
