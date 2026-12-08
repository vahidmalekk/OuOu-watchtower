package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/store/db"
)

// Telegram subscribers: the people and groups that started a channel's bot (ADR-0019). A worker
// records them; operators see who receives the channel's messages here, approve requests and remove
// recipients. Names come from Telegram and are untrusted text.

// channelTelegramDTO is the state of a Telegram channel that accepts subscribers.
type channelTelegramDTO struct {
	BotUsername string     `json:"bot_username"`
	PolledAt    *time.Time `json:"polled_at"`
	PollError   string     `json:"poll_error"`
	Active      int32      `json:"active_subscribers"`
	Pending     int32      `json:"pending_subscribers"`
}

type subscriberDTO struct {
	// ChatID is a string: Telegram IDs can exceed what a JSON number holds exactly in every client.
	ChatID          string     `json:"chat_id"`
	ChatType        string     `json:"chat_type"`
	Username        string     `json:"username"`
	DisplayName     string     `json:"display_name"`
	Status          string     `json:"status"`
	FirstSeenAt     time.Time  `json:"first_seen_at"`
	LastSeenAt      time.Time  `json:"last_seen_at"`
	DecidedAt       *time.Time `json:"decided_at"`
	LastDeliveredAt *time.Time `json:"last_delivered_at"`
	LastError       string     `json:"last_error"`
}

func toSubscriberDTO(s db.TelegramSubscriber) subscriberDTO {
	return subscriberDTO{ChatID: strconv.FormatInt(s.ChatID, 10), ChatType: s.ChatType, Username: s.Username, DisplayName: s.DisplayName,
		Status: s.Status, FirstSeenAt: s.FirstSeenAt, LastSeenAt: s.LastSeenAt, DecidedAt: s.DecidedAt,
		LastDeliveredAt: s.LastDeliveredAt, LastError: s.LastError}
}

type recipientDTO struct {
	ChatID       string    `json:"chat_id"`
	Label        string    `json:"label"`
	State        string    `json:"state"`
	ResponseCode *int32    `json:"response_code"`
	Error        string    `json:"error"`
	AttemptedAt  time.Time `json:"attempted_at"`
}

// deliveryRecipients lists who a delivery was sent to (Telegram deliveries only; empty otherwise).
func (s *Server) deliveryRecipients(ctx context.Context, d db.NotificationDelivery) ([]recipientDTO, error) {
	rows, err := s.q.ListDeliveryRecipients(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	out := make([]recipientDTO, 0, len(rows))
	for _, r := range rows {
		out = append(out, recipientDTO{ChatID: r.ChatID, Label: r.Label, State: r.State, ResponseCode: r.ResponseCode, Error: r.Error, AttemptedAt: r.AttemptedAt})
	}
	return out, nil
}

// telegramBotTaken reports whether another channel already reads the updates of the bot with this hint.
func (s *Server) telegramBotTaken(ctx context.Context, cfg map[string]any, hint string, self db.NotificationChannel) (bool, error) {
	if on, _ := cfg["subscribers"].(bool); !on {
		return false, nil
	}
	n, err := s.q.TelegramBotInUse(ctx, db.TelegramBotInUseParams{Hint: hint, ID: self.ID})
	return n > 0, err
}

const botTakenMessage = "Another channel already collects the people who start this bot. Use one channel per bot, or create a second bot."

func (s *Server) handleListSubscribers(w http.ResponseWriter, r *http.Request, _ *Principal) {
	ch, ok := s.loadChannel(w, r)
	if !ok {
		return
	}
	if ch.Kind != "telegram" {
		writeProblem(w, r, http.StatusNotFound, "Only Telegram channels have subscribers.", nil)
		return
	}
	rows, err := s.q.ListTelegramSubscribers(r.Context(), ch.ID)
	if err != nil {
		s.internalError(w, r, "list subscribers", err)
		return
	}
	out := make([]subscriberDTO, 0, len(rows))
	for _, sub := range rows {
		out = append(out, toSubscriberDTO(sub))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// handleSetSubscriber approves a request ("active") or takes a chat off the list ("removed").
func (s *Server) handleSetSubscriber(w http.ResponseWriter, r *http.Request, p *Principal) {
	ch, ok := s.loadChannel(w, r)
	if !ok {
		return
	}
	chatID, err := strconv.ParseInt(r.PathValue("chat_id"), 10, 64)
	if err != nil || ch.Kind != "telegram" {
		writeProblem(w, r, http.StatusNotFound, "No such subscriber.", nil)
		return
	}
	var in struct {
		Status string `json:"status"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if in.Status != "active" && in.Status != "removed" {
		writeProblem(w, r, http.StatusUnprocessableEntity, "Some fields need attention.", map[string]string{"status": "Choose active or removed."})
		return
	}
	ctx := r.Context()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.internalError(w, r, "begin", err)
		return
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	q := s.q.WithTx(tx)
	cur, err := q.GetTelegramSubscriber(ctx, db.GetTelegramSubscriberParams{ChannelID: ch.ID, ChatID: chatID})
	if errors.Is(err, pgx.ErrNoRows) {
		writeProblem(w, r, http.StatusNotFound, "No such subscriber.", nil)
		return
	}
	if err != nil {
		s.internalError(w, r, "load subscriber", err)
		return
	}
	// Someone who stopped or blocked the bot cannot be switched back on from here: Telegram would refuse
	// the messages, and the choice to receive them is theirs.
	if in.Status == "active" && cur.Status == "stopped" {
		writeProblem(w, r, http.StatusConflict, "This chat stopped the bot. It has to send /start to the bot again.", nil)
		return
	}
	sub := cur
	if cur.Status != in.Status {
		if sub, err = q.SetTelegramSubscriberStatus(ctx, db.SetTelegramSubscriberStatusParams{Status: in.Status, DecidedBy: &p.User.ID,
			ChannelID: ch.ID, ChatID: chatID}); err != nil {
			s.internalError(w, r, "update subscriber", err)
			return
		}
		action := "notification_channel.subscriber_approve"
		if in.Status == "removed" {
			action = "notification_channel.subscriber_remove"
		}
		s.audit(r, q, p, action, "notification_channel", ch.ID.String(), "success",
			map[string]any{"telegram_chat_id": strconv.FormatInt(chatID, 10), "previous_status": cur.Status})
	}
	if err := tx.Commit(ctx); err != nil {
		s.internalError(w, r, "commit", err)
		return
	}
	writeJSON(w, http.StatusOK, toSubscriberDTO(sub))
}
