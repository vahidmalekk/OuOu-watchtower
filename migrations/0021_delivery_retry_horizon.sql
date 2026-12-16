-- +goose Up
-- A notification that cannot be delivered is tried again with growing pauses (30 s, 1 min, 2 min, ...
-- up to 30 min). With five attempts that covered seven and a half minutes: an outage of the chat
-- service or of the outbound link that lasted ten minutes lost a scan's alerts for good, and the
-- changes are not new any more in the next scan. Twelve attempts cover about three hours.
-- Deliveries that are already queued keep the limit they were created with.
ALTER TABLE notification_deliveries ALTER COLUMN max_attempts SET DEFAULT 12;

-- +goose Down
ALTER TABLE notification_deliveries ALTER COLUMN max_attempts SET DEFAULT 5;
