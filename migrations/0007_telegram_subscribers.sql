-- +goose Up
-- Recipients of a Telegram channel that were not typed in by an operator: people (and groups) who
-- started the channel's bot. A Telegram bot cannot list its users, so a worker reads the bot's updates
-- and records who sent /start. chat_id of a private chat is that person's Telegram user ID.
--   pending  started the bot; waits for an operator's approval (channels that require it)
--   active   receives the channel's messages
--   removed  an operator took it off the list; /start does not bring it back
--   stopped  the person sent /stop, blocked the bot, or the bot was removed from the group
CREATE TABLE telegram_subscribers (
    channel_id        uuid NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
    chat_id           bigint NOT NULL,
    chat_type         text NOT NULL CHECK (chat_type IN ('private', 'group', 'supergroup', 'channel')),
    username          text NOT NULL DEFAULT '',   -- untrusted text from Telegram, without the @
    display_name      text NOT NULL DEFAULT '',   -- untrusted text from Telegram
    status            text NOT NULL CHECK (status IN ('pending', 'active', 'removed', 'stopped')),
    first_seen_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at      timestamptz NOT NULL DEFAULT now(),
    decided_by        uuid REFERENCES users (id) ON DELETE SET NULL,
    decided_at        timestamptz,
    last_delivered_at timestamptz,
    last_error        text NOT NULL DEFAULT '',
    PRIMARY KEY (channel_id, chat_id)
);

-- Who one delivery was actually sent to. Only Telegram deliveries have rows: a webhook has a single
-- destination. A retry skips the chats that already received the message.
CREATE TABLE notification_delivery_recipients (
    delivery_id   uuid NOT NULL REFERENCES notification_deliveries (id) ON DELETE CASCADE,
    chat_id       text NOT NULL,              -- as sent to Telegram: a number or @channelname
    label         text NOT NULL DEFAULT '',   -- name at the time of sending
    state         text NOT NULL CHECK (state IN ('DELIVERED', 'FAILED')),
    response_code integer,
    error         text NOT NULL DEFAULT '',
    attempted_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (delivery_id, chat_id)
);

-- State of reading a bot's updates (channels with config.subscribers = true only).
ALTER TABLE notification_channels
    ADD COLUMN tg_update_offset bigint NOT NULL DEFAULT 0,
    ADD COLUMN tg_bot_username  text NOT NULL DEFAULT '',
    ADD COLUMN tg_polled_at     timestamptz,
    ADD COLUMN tg_next_poll_at  timestamptz NOT NULL DEFAULT now(),
    ADD COLUMN tg_poll_error    text NOT NULL DEFAULT '',
    ADD COLUMN tg_poll_lease    timestamptz;

-- +goose Down
ALTER TABLE notification_channels
    DROP COLUMN tg_update_offset,
    DROP COLUMN tg_bot_username,
    DROP COLUMN tg_polled_at,
    DROP COLUMN tg_next_poll_at,
    DROP COLUMN tg_poll_error,
    DROP COLUMN tg_poll_lease;
DROP TABLE notification_delivery_recipients;
DROP TABLE telegram_subscribers;
