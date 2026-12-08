-- name: ClaimTelegramPoll :one
-- One worker at a time reads a bot's updates: Telegram rejects concurrent getUpdates calls.
UPDATE notification_channels
SET tg_poll_lease = now() + interval '60 seconds'
WHERE id = (
    SELECT c.id FROM notification_channels c
    WHERE c.kind = 'telegram' AND c.enabled
      -- updates are needed for subscribers (/start) and for the Details button of asset cards
      AND (c.config ->> 'subscribers' = 'true' OR COALESCE(c.config ->> 'asset_cards', 'true') <> 'false')
      AND c.tg_next_poll_at <= now()
      AND (c.tg_poll_lease IS NULL OR c.tg_poll_lease < now())
    ORDER BY c.tg_next_poll_at
    FOR UPDATE SKIP LOCKED
    LIMIT 1)
RETURNING *;

-- name: FinishTelegramPoll :exec
UPDATE notification_channels
SET tg_update_offset = GREATEST(tg_update_offset, sqlc.arg(update_offset)::bigint),
    tg_bot_username = CASE WHEN sqlc.arg(bot_username)::text <> '' THEN sqlc.arg(bot_username)::text ELSE tg_bot_username END,
    tg_polled_at = now(), tg_next_poll_at = sqlc.arg(next_poll_at), tg_poll_error = sqlc.arg(poll_error), tg_poll_lease = NULL
WHERE id = sqlc.arg(id);

-- name: ResetTelegramPoll :exec
-- A different bot token means a different bot: its updates start from the beginning.
UPDATE notification_channels
SET tg_update_offset = 0, tg_bot_username = '', tg_poll_error = '', tg_next_poll_at = now(), tg_poll_lease = NULL
WHERE id = $1;

-- name: TelegramBotInUse :one
-- Two channels reading the same bot would steal each other's updates. The hint holds the bot's ID.
SELECT count(*) FROM notification_channels
WHERE kind = 'telegram' AND config ->> 'subscribers' = 'true' AND hint = sqlc.arg(hint) AND id <> sqlc.arg(id);

-- name: SubscribeTelegram :one
-- /start. An operator's removal is final; an approved subscriber stays approved.
INSERT INTO telegram_subscribers (channel_id, chat_id, chat_type, username, display_name, status)
VALUES (sqlc.arg(channel_id), sqlc.arg(chat_id), sqlc.arg(chat_type), sqlc.arg(username), sqlc.arg(display_name), sqlc.arg(status))
ON CONFLICT (channel_id, chat_id) DO UPDATE
SET chat_type = EXCLUDED.chat_type, username = EXCLUDED.username, display_name = EXCLUDED.display_name, last_seen_at = now(),
    last_error = CASE WHEN telegram_subscribers.status = 'stopped' THEN '' ELSE telegram_subscribers.last_error END,
    status = CASE WHEN telegram_subscribers.status IN ('removed', 'active') THEN telegram_subscribers.status ELSE EXCLUDED.status END
RETURNING *;

-- name: GetTelegramSubscriber :one
SELECT * FROM telegram_subscribers WHERE channel_id = $1 AND chat_id = $2;

-- name: TouchTelegramSubscriber :exec
UPDATE telegram_subscribers
SET username = sqlc.arg(username), display_name = sqlc.arg(display_name), last_seen_at = now()
WHERE channel_id = sqlc.arg(channel_id) AND chat_id = sqlc.arg(chat_id);

-- name: StopTelegramSubscriber :execrows
UPDATE telegram_subscribers
SET status = 'stopped', last_error = sqlc.arg(reason), last_seen_at = now()
WHERE channel_id = sqlc.arg(channel_id) AND chat_id = sqlc.arg(chat_id) AND status IN ('pending', 'active');

-- name: SetTelegramSubscriberStatus :one
UPDATE telegram_subscribers
SET status = sqlc.arg(status), decided_by = sqlc.narg(decided_by), decided_at = now()
WHERE channel_id = sqlc.arg(channel_id) AND chat_id = sqlc.arg(chat_id)
RETURNING *;

-- name: MarkTelegramSubscriberDelivered :exec
UPDATE telegram_subscribers SET last_delivered_at = now(), last_error = ''
WHERE channel_id = $1 AND chat_id = $2;

-- name: CountPendingTelegramSubscribers :one
SELECT count(*) FROM telegram_subscribers WHERE channel_id = $1 AND status = 'pending';

-- name: ListTelegramSubscribers :many
SELECT * FROM telegram_subscribers
WHERE channel_id = $1
ORDER BY array_position(ARRAY['pending', 'active', 'stopped', 'removed'], status), first_seen_at, chat_id
LIMIT 2000;

-- name: ListActiveTelegramSubscribers :many
SELECT * FROM telegram_subscribers WHERE channel_id = $1 AND status = 'active' ORDER BY first_seen_at, chat_id;

-- name: TelegramSubscriberCounts :many
SELECT channel_id, count(*) FILTER (WHERE status = 'active')::int AS active, count(*) FILTER (WHERE status = 'pending')::int AS pending
FROM telegram_subscribers GROUP BY channel_id;

-- name: UpsertDeliveryRecipient :exec
INSERT INTO notification_delivery_recipients (delivery_id, chat_id, label, state, response_code, error)
VALUES (sqlc.arg(delivery_id), sqlc.arg(chat_id), sqlc.arg(label), sqlc.arg(state), sqlc.narg(response_code), sqlc.arg(error))
ON CONFLICT (delivery_id, chat_id) DO UPDATE
SET label = EXCLUDED.label, state = EXCLUDED.state, response_code = EXCLUDED.response_code, error = EXCLUDED.error, attempted_at = now();

-- name: ListDeliveryRecipients :many
SELECT * FROM notification_delivery_recipients WHERE delivery_id = $1 ORDER BY state DESC, attempted_at, chat_id;

-- name: DeliveryRecipientCounts :many
SELECT delivery_id, count(*) FILTER (WHERE state = 'DELIVERED')::int AS delivered, count(*) FILTER (WHERE state = 'FAILED')::int AS failed
FROM notification_delivery_recipients
WHERE delivery_id = ANY(sqlc.arg(ids)::uuid[])
GROUP BY delivery_id;
