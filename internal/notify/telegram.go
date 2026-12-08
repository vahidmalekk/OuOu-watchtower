package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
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
	// Callback is set when someone pressed a button under one of the bot's messages.
	Callback *TelegramCallback
}

// TelegramCallback is a press on an inline button. Data is what the button carried; it comes back
// through Telegram and must be validated like any other input.
type TelegramCallback struct {
	ID        string
	MessageID int64
	Data      string
	// HasPhoto: the message is a picture with a caption, whose text is edited and limited differently.
	HasPhoto bool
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
		CallbackQuery *struct {
			ID      string `json:"id"`
			Data    string `json:"data"`
			Message *struct {
				MessageID int64             `json:"message_id"`
				Chat      tgChat            `json:"chat"`
				Photo     []json.RawMessage `json:"photo"`
			} `json:"message"`
		} `json:"callback_query"`
		MyChatMember *struct {
			Chat          tgChat `json:"chat"`
			NewChatMember struct {
				Status string `json:"status"`
			} `json:"new_chat_member"`
		} `json:"my_chat_member"`
	}
	payload := map[string]any{"offset": offset, "limit": 100, "timeout": 0, "allowed_updates": []string{"message", "my_chat_member", "callback_query"}}
	if err := telegramCall(ctx, s, token, "getUpdates", payload, &raw); err != nil {
		return nil, err
	}
	out := make([]TelegramUpdate, 0, len(raw))
	for _, u := range raw {
		up := TelegramUpdate{ID: u.UpdateID}
		switch {
		case u.CallbackQuery != nil:
			// A press on a button under a message that is too old to be edited has no message.
			cb := &TelegramCallback{ID: cleanText(u.CallbackQuery.ID, 64), Data: cleanText(u.CallbackQuery.Data, 64)}
			if m := u.CallbackQuery.Message; m != nil {
				up.Chat, cb.MessageID, cb.HasPhoto = m.Chat.chat(), m.MessageID, len(m.Photo) > 0
			}
			up.Callback = cb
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

// TelegramEditMessage replaces the text and buttons of a message the bot sent (HTML mode). Telegram
// answers 400 "message is not modified" when nothing would change; that is not a failure.
func TelegramEditMessage(ctx context.Context, s Settings, token string, chatID, messageID int64, text string, keyboard map[string]any) error {
	payload := map[string]any{"chat_id": chatID, "message_id": messageID, "text": text, "parse_mode": "HTML",
		"disable_web_page_preview": true, "reply_markup": keyboard}
	err := telegramCall(ctx, s, token, "editMessageText", payload, nil)
	var te *TelegramError
	if errors.As(err, &te) && te.Status == 400 && strings.Contains(te.Description, "not modified") {
		return nil
	}
	return err
}

// TelegramMaxCaption is Telegram's limit for the text under a picture, in characters.
const TelegramMaxCaption = 1024

// TelegramEditCaption replaces the caption and buttons of a picture the bot sent (HTML mode).
func TelegramEditCaption(ctx context.Context, s Settings, token string, chatID, messageID int64, caption string, keyboard map[string]any) error {
	payload := map[string]any{"chat_id": chatID, "message_id": messageID, "caption": caption, "parse_mode": "HTML", "reply_markup": keyboard}
	err := telegramCall(ctx, s, token, "editMessageCaption", payload, nil)
	var te *TelegramError
	if errors.As(err, &te) && te.Status == 400 && strings.Contains(te.Description, "not modified") {
		return nil
	}
	return err
}

// TelegramReply sends an HTML message as a reply to one of the bot's own messages.
func TelegramReply(ctx context.Context, s Settings, token string, chatID, replyTo int64, text string) error {
	payload := map[string]any{"chat_id": chatID, "text": text, "parse_mode": "HTML", "disable_web_page_preview": true,
		"reply_parameters": map[string]any{"message_id": replyTo, "allow_sending_without_reply": true}}
	return telegramCall(ctx, s, token, "sendMessage", payload, nil)
}

// SendTelegramPhoto sends a JPEG with an HTML caption and optional buttons to one chat. The result
// and error follow Send: Retry tells whether trying again can help, and the error never contains
// the token.
func SendTelegramPhoto(ctx context.Context, s Settings, token, chat string, jpeg []byte, caption string, keyboard map[string]any) (Result, error) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("chat_id", chat)
	_ = mw.WriteField("caption", caption)
	_ = mw.WriteField("parse_mode", "HTML")
	if keyboard != nil {
		kb, err := json.Marshal(keyboard)
		if err != nil {
			return Result{}, err
		}
		_ = mw.WriteField("reply_markup", string(kb))
	}
	part, err := mw.CreateFormFile("photo", "screenshot.jpg")
	if err != nil {
		return Result{}, err
	}
	_, _ = part.Write(jpeg)
	if err := mw.Close(); err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()
	endpoint := strings.TrimRight(s.TelegramAPIBase, "/") + "/bot" + token + "/sendPhoto"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &body)
	if err != nil {
		return Result{}, errors.New("the Telegram API address is not valid")
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("User-Agent", "Watchtower-Notifier")
	resp, err := s.Policy.Client(s.Timeout).Do(req)
	if err != nil {
		var blocked *BlockedError
		if errors.As(err, &blocked) {
			return Result{Retry: false}, blocked
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return Result{Retry: true}, fmt.Errorf("request failed: %s", scrub(err.Error(), token))
	}
	defer resp.Body.Close()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	res := Result{StatusCode: resp.StatusCode}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return res, nil
	}
	res.Retry = resp.StatusCode == 429 || resp.StatusCode >= 500
	msg := fmt.Sprintf("destination answered HTTP %d", resp.StatusCode)
	var tg struct {
		Description string `json:"description"`
	}
	if json.Unmarshal(snippet, &tg) == nil && tg.Description != "" {
		msg += ": " + scrub(tg.Description, token)
	}
	return res, errors.New(msg)
}

// TelegramAnswerCallback ends the "loading" state of a pressed button. notice, when not empty, is
// shown to the person who pressed it as a short pop-up.
func TelegramAnswerCallback(ctx context.Context, s Settings, token, callbackID, notice string) error {
	payload := map[string]any{"callback_query_id": callbackID}
	if notice != "" {
		payload["text"], payload["show_alert"] = notice, false
	}
	return telegramCall(ctx, s, token, "answerCallbackQuery", payload, nil)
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
