-- +goose Up
-- Telegram asset cards: besides the one digest per scan, a Telegram channel sends every newly found
-- subdomain as its own message with a "Details" button. Each card is its own delivery, so it is
-- retried, recorded per recipient and shown in the delivery history like any other message.
ALTER TABLE notification_deliveries
    ADD COLUMN asset_id uuid REFERENCES assets (id) ON DELETE SET NULL,
    ADD COLUMN format text NOT NULL DEFAULT '' CHECK (format IN ('', 'html'));
ALTER TABLE notification_deliveries DROP CONSTRAINT notification_deliveries_kind_check;
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_kind_check CHECK (kind IN ('scan', 'test', 'asset'));
-- One card per asset per channel per scan: re-processing a scan can never send it twice.
CREATE UNIQUE INDEX notification_deliveries_asset_key ON notification_deliveries (channel_id, scan_id, asset_id) WHERE kind = 'asset';
CREATE INDEX notification_deliveries_asset_idx ON notification_deliveries (asset_id, channel_id) WHERE kind = 'asset';

-- +goose Down
DROP INDEX notification_deliveries_asset_idx;
DROP INDEX notification_deliveries_asset_key;
DELETE FROM notification_deliveries WHERE kind = 'asset';
ALTER TABLE notification_deliveries DROP CONSTRAINT notification_deliveries_kind_check;
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_kind_check CHECK (kind IN ('scan', 'test'));
ALTER TABLE notification_deliveries DROP COLUMN format, DROP COLUMN asset_id;
