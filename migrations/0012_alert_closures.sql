-- +goose Up
-- An alert that someone has dealt with is closed, with the reason. The event itself is never
-- changed: closing only records who closed it, when and why, and can be undone.
CREATE TABLE alert_closures (
    event_id  uuid PRIMARY KEY REFERENCES events (id) ON DELETE CASCADE,
    closed_by uuid REFERENCES users (id) ON DELETE SET NULL,
    closed_at timestamptz NOT NULL DEFAULT now(),
    reason    text NOT NULL CHECK (length(reason) BETWEEN 3 AND 500)
);
CREATE INDEX alert_closures_closed_at_idx ON alert_closures (closed_at DESC);

-- +goose Down
DROP TABLE alert_closures;
