package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/notify"
	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// Telegram subscribers (ADR-0019). A channel with "subscribers" switched on sends to everyone who
// started its bot. Telegram offers no list of a bot's users, so a worker reads the bot's updates and
// records who sent /start; an operator sees and manages the list in the web interface.

// telegramPollEvery is the pause between two reads of one bot's updates (a variable so tests can shorten it).
var telegramPollEvery = 2 * time.Second

const (
	// telegramMaxPending bounds the approval queue: anyone on Telegram can write to a bot.
	telegramMaxPending = 500
	// telegramMaxPresses bounds the button presses answered in one pass over the updates.
	telegramMaxPresses = 30
	// telegramMaxReplies bounds the answers sent in one pass over the updates.
	telegramMaxReplies = 25
	// telegramSendBudget is how long one delivery attempt may spend on its recipients; the rest are
	// sent by the next attempt. It must stay below the delivery lease (90 s) minus one request timeout.
	telegramSendBudget = 60 * time.Second
	telegramSendGap    = 60 * time.Millisecond // stays under Telegram's limit of about 30 messages a second
)

// telegramOptions are the non-secret settings of a Telegram channel.
type telegramOptions struct {
	ChatID      string `json:"chat_id"`
	Subscribers bool   `json:"subscribers"`
	AutoApprove bool   `json:"auto_approve"`
	// AssetCards: each new host as its own message with a Details button. On unless switched off.
	AssetCards *bool `json:"asset_cards"`
}

func (o telegramOptions) cards() bool { return o.AssetCards == nil || *o.AssetCards }

func telegramConfig(raw []byte) telegramOptions {
	var o telegramOptions
	_ = json.Unmarshal(raw, &o)
	return o
}

// telegramLoop reads bot updates until ctx is cancelled. A failure here never affects scans or
// deliveries to people who are already subscribed.
func (w *Worker) telegramLoop(ctx context.Context) {
	t := time.NewTicker(w.cfg.Worker.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for i := 0; i < 10 && ctx.Err() == nil; i++ {
				if !w.safely("a Telegram poll", func() bool { return w.pollTelegramOne(ctx) }) {
					break
				}
			}
		}
	}
}

// pollTelegramOne reads the updates of one due channel. It returns false when no channel is due.
func (w *Worker) pollTelegramOne(ctx context.Context) bool {
	ch, err := w.q.ClaimTelegramPoll(ctx)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
			w.log.Warn("telegram poll claim failed", "error", err.Error())
		}
		return false
	}
	bg := context.WithoutCancel(ctx)
	log := w.log.With("channel_id", ch.ID.String())
	offset, username := ch.TgUpdateOffset, ""
	finish := func(problem string, wait time.Duration) {
		if err := w.q.FinishTelegramPoll(bg, db.FinishTelegramPollParams{UpdateOffset: offset, BotUsername: username,
			NextPollAt: time.Now().Add(wait), PollError: problem, ID: ch.ID}); err != nil {
			log.Error("could not record the telegram poll", "error", err.Error())
		}
		if problem != "" && problem != ch.TgPollError {
			log.Warn("telegram updates could not be read", "error", problem)
		}
	}
	token, err := w.box.Open(ch.Secret, "channel:"+ch.ID.String())
	if err != nil {
		finish("The bot token could not be decrypted on this worker (master key missing or changed).", 5*time.Minute)
		return true
	}
	problemOf := func(err error) (string, time.Duration) {
		var te *notify.TelegramError
		switch {
		case errors.As(err, &te) && te.Status == 409:
			return "Another program is reading this bot's messages (or a webhook is set on it), so Watchtower cannot see who starts the bot. Use a bot that only Watchtower uses. " + te.Error(), 2 * time.Minute
		case errors.As(err, &te) && te.Permanent():
			return "Telegram rejected the bot token. " + te.Error(), 5 * time.Minute
		}
		return err.Error(), 30 * time.Second
	}
	if ch.TgBotUsername == "" {
		if username, err = notify.TelegramBotUsername(ctx, w.notifyCf, string(token)); err != nil {
			if ctx.Err() != nil {
				finish(ch.TgPollError, 0)
				return false
			}
			finish(problemOf(err))
			return true
		}
	}
	updates, err := notify.TelegramGetUpdates(ctx, w.notifyCf, string(token), offset)
	if err != nil {
		if ctx.Err() != nil {
			finish(ch.TgPollError, 0)
			return false
		}
		finish(problemOf(err))
		return true
	}
	opts := telegramConfig(ch.Config)
	replies := 0
	presses := 0
	for _, u := range updates {
		if u.Callback != nil {
			// A press on a card's button. It is answered at most once: a failure is logged and the
			// update is confirmed anyway, because a press that is minutes old is of no use.
			if presses < telegramMaxPresses {
				presses++
				w.handleCardPress(ctx, log, ch, opts, string(token), u)
			}
			if u.ID >= offset {
				offset = u.ID + 1
			}
			continue
		}
		if !opts.Subscribers {
			// This bot's updates are read only for its cards' buttons: messages are not acted on.
			if u.ID >= offset {
				offset = u.ID + 1
			}
			continue
		}
		// A database error stops the pass before this update is confirmed, so it is read again.
		reply, err := w.handleTelegramUpdate(bg, ch, opts, u)
		if err != nil {
			finish("Recording a subscriber failed: "+err.Error(), 30*time.Second)
			return true
		}
		if u.ID >= offset {
			offset = u.ID + 1
		}
		if reply == "" || replies >= telegramMaxReplies {
			continue
		}
		replies++
		// Answers are a courtesy: a failure is logged, never retried.
		if _, err := notify.Send(ctx, w.notifyCf, "telegram", string(token), map[string]any{"chat_id": strconv.FormatInt(u.Chat.ID, 10)}, reply); err != nil {
			log.Info("telegram reply not sent", "error", err.Error())
		}
		time.Sleep(telegramSendGap)
	}
	finish("", telegramPollEvery)
	return true
}

// handleCardPress answers a press on the button under an asset card by rewriting that message in
// place: the short form, or the short form followed by the host's current Nuclei findings.
//
// The press comes from Telegram and is treated as untrusted: the chat must be a recipient of this
// channel, the button's data must be exactly an action and an asset ID, and the asset must be one this
// channel was sent a card for. Anything else is answered with a neutral notice and discloses nothing.
func (w *Worker) handleCardPress(ctx context.Context, log *slog.Logger, ch db.NotificationChannel, opts telegramOptions, token string, u notify.TelegramUpdate) {
	cb := u.Callback
	answer := func(notice string) {
		if err := notify.TelegramAnswerCallback(ctx, w.notifyCf, token, cb.ID, notice); err != nil {
			log.Info("telegram button press not answered", "error", err.Error())
		}
	}
	const gone = "These details are no longer available."
	if cb.ID == "" {
		return
	}
	if !opts.cards() || cb.MessageID == 0 || u.Chat.ID == 0 {
		answer(gone)
		return
	}
	chatID := strconv.FormatInt(u.Chat.ID, 10)
	allowed := opts.ChatID == chatID ||
		(strings.HasPrefix(opts.ChatID, "@") && u.Chat.Username != "" && strings.EqualFold(opts.ChatID[1:], u.Chat.Username))
	if !allowed && opts.Subscribers {
		if sub, err := w.q.GetTelegramSubscriber(ctx, db.GetTelegramSubscriberParams{ChannelID: ch.ID, ChatID: u.Chat.ID}); err == nil && sub.Status == "active" {
			allowed = true
		}
	}
	action, rawID, ok := notify.ParseCardCallback(cb.Data)
	if !allowed || !ok {
		if !allowed {
			log.Warn("telegram button pressed in a chat that is not a recipient", "telegram_chat_id", u.Chat.ID)
		}
		answer(gone)
		return
	}
	pressed, err := uuid.Parse(rawID)
	if err != nil {
		answer(gone)
		return
	}
	// The button names the delivery: the card as this channel was sent it. Its text stays the head of
	// the message, so what the card announced (a new host, or what changed) is kept while a report is
	// open. A card sent by an earlier version names the asset instead, and its head is written anew.
	assetID, head := pressed, ""
	if d, err := w.q.GetAssetDelivery(ctx, db.GetAssetDeliveryParams{ID: pressed, ChannelID: ch.ID}); err == nil && d.AssetID != nil {
		assetID, head = *d.AssetID, d.Body
	} else if sent, err := w.q.AssetCardSent(ctx, db.AssetCardSentParams{ChannelID: ch.ID, AssetID: pressed}); err != nil || !sent {
		answer(gone)
		return
	}
	card, ok, err := notify.LoadAssetCard(ctx, w.q, assetID)
	if err != nil || !ok {
		answer("This host is no longer in the inventory.")
		return
	}
	card.ButtonID = rawID
	now := time.Now()
	if head == "" {
		head = card.View(notify.CardActionSummary, now)
	}
	text := head + card.Report(action, now, notify.TelegramMaxText-len([]rune(head)))
	switch {
	case !cb.HasPhoto:
		err = notify.TelegramEditMessage(ctx, w.notifyCf, token, u.Chat.ID, cb.MessageID, text, card.Keyboard(action))
	case len([]rune(text)) <= notify.TelegramMaxCaption:
		// A card with a screenshot: the text under the picture is rewritten in place.
		err = notify.TelegramEditCaption(ctx, w.notifyCf, token, u.Chat.ID, cb.MessageID, text, card.Keyboard(action))
	default:
		// The report does not fit under a picture (1024 characters): it is sent as a reply to the card,
		// and the card keeps its Details button.
		err = notify.TelegramReply(ctx, w.notifyCf, token, u.Chat.ID, cb.MessageID, text)
	}
	if err != nil {
		log.Info("telegram card not updated", "error", err.Error())
		answer("The details could not be shown. Try again in a moment.")
		return
	}
	answer("")
}

// handleTelegramUpdate applies one update to the subscriber list and returns the answer to send, if any.
// The answers are fixed texts: nothing a stranger typed is echoed, and nothing about the installation
// is disclosed to someone who is not an approved recipient.
func (w *Worker) handleTelegramUpdate(ctx context.Context, ch db.NotificationChannel, opts telegramOptions, u notify.TelegramUpdate) (string, error) {
	chat := u.Chat
	if chat.ID == 0 || !notify.ValidTelegramChatType(chat.Type) {
		return "", nil
	}
	log := w.log.With("channel_id", ch.ID.String(), "telegram_chat_id", chat.ID)
	key := db.GetTelegramSubscriberParams{ChannelID: ch.ID, ChatID: chat.ID}
	stop := func(reason string) (int64, error) {
		return w.q.StopTelegramSubscriber(ctx, db.StopTelegramSubscriberParams{Reason: reason, ChannelID: ch.ID, ChatID: chat.ID})
	}
	subscribe := func() (string, error) {
		cur, err := w.q.GetTelegramSubscriber(ctx, key)
		isNew := errors.Is(err, pgx.ErrNoRows)
		if err != nil && !isNew {
			return "", err
		}
		status := "pending"
		if opts.AutoApprove {
			status = "active"
		}
		if status == "pending" && (isNew || cur.Status == "stopped") {
			n, err := w.q.CountPendingTelegramSubscribers(ctx, ch.ID)
			if err != nil {
				return "", err
			}
			if n >= telegramMaxPending {
				log.Warn("telegram subscription request ignored: too many requests are waiting for approval", "waiting", n)
				return "Your request could not be recorded right now. Please try again later.", nil
			}
		}
		sub, err := w.q.SubscribeTelegram(ctx, db.SubscribeTelegramParams{ChannelID: ch.ID, ChatID: chat.ID, ChatType: chat.Type,
			Username: chat.Username, DisplayName: chat.DisplayName, Status: status})
		if err != nil {
			return "", err
		}
		if isNew || cur.Status != sub.Status {
			log.Info("telegram subscriber recorded", "status", sub.Status, "chat_type", chat.Type)
		}
		id := strconv.FormatInt(chat.ID, 10)
		switch sub.Status {
		case "active":
			return "Watchtower notifications are now sent to this chat.\nSend /stop to stop receiving them.\nTelegram ID of this chat: " + id, nil
		case "removed":
			return "This chat was removed from the recipients by an operator. Ask them to add it again.\nTelegram ID of this chat: " + id, nil
		default:
			return "Your request was recorded. An operator has to approve it before anything is sent to this chat.\nTelegram ID of this chat: " + id, nil
		}
	}

	switch {
	case u.Membership == "kicked" || u.Membership == "left":
		reason := "The bot was removed from this chat."
		if chat.Type == "private" {
			reason = "This person blocked the bot."
		}
		if n, err := stop(reason); err != nil {
			return "", err
		} else if n > 0 {
			log.Info("telegram subscriber stopped", "reason", reason)
		}
		return "", nil
	case u.Membership != "":
		// The bot was added to a group or channel: that is the group's way of pressing Start. In a private
		// chat the person's own /start message does it.
		if chat.Type == "private" {
			return "", nil
		}
		return subscribe()
	case u.Command == "start":
		return subscribe()
	case u.Command == "stop":
		n, err := stop("Sent /stop.")
		if err != nil {
			return "", err
		}
		if n > 0 {
			log.Info("telegram subscriber stopped", "reason", "sent /stop")
		}
		return "Nothing more will be sent to this chat. Send /start to ask for notifications again.", nil
	case u.Command == "help" || u.Command == "id":
		return "This bot sends Watchtower notifications.\n/start — ask to receive them in this chat\n/stop — stop receiving them\nTelegram ID of this chat: " + strconv.FormatInt(chat.ID, 10), nil
	}
	// Any other message only refreshes the name shown in the list.
	return "", w.q.TouchTelegramSubscriber(ctx, db.TouchTelegramSubscriberParams{Username: chat.Username, DisplayName: chat.DisplayName,
		ChannelID: ch.ID, ChatID: chat.ID})
}

type telegramRecipient struct {
	chat  string // as sent to Telegram
	id    int64  // subscriber's chat ID; 0 for the configured chat
	label string
}

// sendTelegram delivers one message to every recipient of a Telegram channel — the configured chat and
// the approved subscribers — and records the outcome per recipient. A recipient that already received
// this delivery in an earlier attempt is skipped, so a retry never sends twice.
func (w *Worker) sendTelegram(ctx context.Context, log *slog.Logger, d db.NotificationDelivery, ch db.NotificationChannel, token string) (code *int32, retry bool, err error) {
	bg := context.WithoutCancel(ctx)
	opts := telegramConfig(ch.Config)
	var recipients []telegramRecipient
	seen := map[string]bool{}
	if opts.ChatID != "" {
		recipients = append(recipients, telegramRecipient{chat: opts.ChatID, label: "Configured chat"})
		seen[opts.ChatID] = true
	}
	if opts.Subscribers {
		subs, err := w.q.ListActiveTelegramSubscribers(ctx, ch.ID)
		if err != nil {
			return nil, true, errors.New("The list of subscribers could not be read.")
		}
		for _, s := range subs {
			chat := strconv.FormatInt(s.ChatID, 10)
			if seen[chat] {
				continue
			}
			seen[chat] = true
			label := s.DisplayName
			if s.Username != "" {
				label = (label + " @" + s.Username)
			}
			recipients = append(recipients, telegramRecipient{chat: chat, id: s.ChatID, label: label})
		}
	}
	if len(recipients) == 0 {
		return nil, false, errors.New("Nobody receives this channel yet: no approved subscriber and no chat ID.")
	}
	earlier, err := w.q.ListDeliveryRecipients(ctx, d.ID)
	if err != nil {
		return nil, true, errors.New("The delivery's recipients could not be read.")
	}
	done := map[string]bool{}
	for _, r := range earlier {
		if r.State == "DELIVERED" {
			done[r.ChatID] = true
		}
	}
	record := func(r telegramRecipient, state string, status int, problem string) {
		var rc *int32
		if status != 0 {
			c := int32(status)
			rc = &c
		}
		if err := w.q.UpsertDeliveryRecipient(bg, db.UpsertDeliveryRecipientParams{DeliveryID: d.ID, ChatID: r.chat, Label: r.label,
			State: state, ResponseCode: rc, Error: problem}); err != nil {
			log.Error("could not record a delivery recipient", "error", err.Error())
		}
	}
	// The host's screenshot, sent with an asset card when its text fits a picture's caption.
	var photo []byte
	if d.Kind == "asset" && d.AssetID != nil && len([]rune(d.Body)) <= notify.TelegramMaxCaption {
		if shot, err := w.q.GetScreenshot(ctx, *d.AssetID); err == nil {
			photo = shot.Image
		}
	}
	started := time.Now()
	delivered, failed, waiting := 0, 0, 0
	var firstProblem string
	var lastCode int
	for i, r := range recipients {
		if done[r.chat] {
			delivered++
			continue
		}
		if ctx.Err() != nil || time.Since(started) > telegramSendBudget {
			waiting = len(recipients) - i - countDone(recipients[i:], done)
			break
		}
		msg := map[string]any{"chat_id": r.chat}
		var res notify.Result
		var err error
		if d.Kind == "asset" && d.AssetID != nil {
			// An asset card: HTML, with the Details button, and the host's screenshot when there is one
			// and the text fits under a picture.
			kb := notify.AssetCard{ButtonID: d.ID.String()}.Keyboard(notify.CardActionSummary)
			msg["parse_mode"] = "HTML"
			msg["reply_markup"] = kb
			if len(photo) > 0 {
				res, err = notify.SendTelegramPhoto(ctx, w.notifyCf, token, r.chat, photo, d.Body, kb)
				if err != nil && res.StatusCode == 400 {
					// Telegram refused the picture (too large, unreadable): the text alone still goes out.
					log.Info("telegram refused the screenshot; sending the text only", "error", err.Error())
					res, err = notify.Send(ctx, w.notifyCf, "telegram", token, msg, d.Body)
				}
			} else {
				res, err = notify.Send(ctx, w.notifyCf, "telegram", token, msg, d.Body)
			}
		} else {
			res, err = notify.Send(ctx, w.notifyCf, "telegram", token, msg, d.Body)
		}
		if res.StatusCode != 0 {
			lastCode = res.StatusCode
		}
		if err == nil {
			delivered++
			record(r, "DELIVERED", res.StatusCode, "")
			if r.id != 0 {
				if err := w.q.MarkTelegramSubscriberDelivered(bg, db.MarkTelegramSubscriberDeliveredParams{ChannelID: ch.ID, ChatID: r.id}); err != nil {
					log.Error("could not record a subscriber's delivery", "error", err.Error())
				}
			}
			time.Sleep(telegramSendGap)
			continue
		}
		if firstProblem == "" {
			firstProblem = err.Error()
		}
		record(r, "FAILED", res.StatusCode, err.Error())
		switch {
		case res.StatusCode == 401 || res.StatusCode == 404:
			// The token itself is refused: no recipient can be reached.
			return codePtr(res.StatusCode), false, err
		case res.StatusCode == 429:
			// Telegram asks to slow down: stop here, the next attempt continues with the rest.
			waiting = len(recipients) - i - countDone(recipients[i:], done)
			retry = true
		case res.Retry:
			retry = true
			waiting++
		default:
			failed++
			// The person blocked the bot or the chat is gone: they stop being a recipient until they press
			// Start again. A message Telegram refuses for its own sake (too long, malformed) is this
			// delivery's failure and says nothing about the recipient.
			if r.id != 0 && notify.TelegramRecipientGone(res.StatusCode, err.Error()) {
				if _, err := w.q.StopTelegramSubscriber(bg, db.StopTelegramSubscriberParams{Reason: "Telegram refused the message: " + err.Error(),
					ChannelID: ch.ID, ChatID: r.id}); err != nil {
					log.Error("could not stop a subscriber", "error", err.Error())
				}
			}
		}
		if res.StatusCode == 429 {
			break
		}
		time.Sleep(telegramSendGap)
	}
	if waiting > 0 {
		retry = true
	}
	total := len(recipients)
	switch {
	case retry:
		msg := fmt.Sprintf("Delivered to %d of %d recipients; %d still to be sent.", delivered, total, total-delivered-failed)
		if firstProblem != "" {
			msg += " " + firstProblem
		}
		return codePtr(lastCode), true, errors.New(msg)
	case delivered == 0:
		return codePtr(lastCode), false, fmt.Errorf("None of the %d recipients received the message. %s", total, firstProblem)
	}
	if failed > 0 {
		log.Warn("notification not delivered to every recipient", "delivered", delivered, "failed", failed)
	}
	return codePtr(200), false, nil
}

func countDone(rs []telegramRecipient, done map[string]bool) int {
	n := 0
	for _, r := range rs {
		if done[r.chat] {
			n++
		}
	}
	return n
}

func codePtr(status int) *int32 {
	if status == 0 {
		return nil
	}
	c := int32(status)
	return &c
}
