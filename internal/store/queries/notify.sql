-- name: CreateChannel :one
INSERT INTO notification_channels (id, project_id, kind, name, enabled, config, secret, hint, event_types, min_severity, vuln_min_severity, created_by)
VALUES (sqlc.arg(id), sqlc.narg(project_id), sqlc.arg(kind), sqlc.arg(name), sqlc.arg(enabled), sqlc.arg(config),
        sqlc.arg(secret), sqlc.arg(hint), sqlc.arg(event_types), sqlc.arg(min_severity), sqlc.arg(vuln_min_severity), sqlc.narg(created_by))
RETURNING *;

-- name: UpdateChannel :one
UPDATE notification_channels
SET project_id = sqlc.narg(project_id), name = sqlc.arg(name), enabled = sqlc.arg(enabled), config = sqlc.arg(config),
    event_types = sqlc.arg(event_types), min_severity = sqlc.arg(min_severity),
    vuln_min_severity = sqlc.arg(vuln_min_severity), updated_at = now()
WHERE id = sqlc.arg(id)
RETURNING *;

-- name: UpdateChannelSecret :exec
UPDATE notification_channels SET secret = sqlc.arg(secret), hint = sqlc.arg(hint), updated_at = now() WHERE id = sqlc.arg(id);

-- name: GetChannel :one
SELECT * FROM notification_channels WHERE id = $1;

-- name: ListChannels :many
SELECT c.*, COALESCE(p.name, '')::text AS project_name
FROM notification_channels c LEFT JOIN projects p ON p.id = c.project_id
ORDER BY lower(c.name), c.id;

-- name: ListChannelsForProject :many
SELECT * FROM notification_channels WHERE enabled AND (project_id IS NULL OR project_id = $1) ORDER BY id;

-- name: DeleteChannel :execrows
DELETE FROM notification_channels WHERE id = $1;

-- name: InsertScanDelivery :execrows
INSERT INTO notification_deliveries (id, channel_id, project_id, scan_id, kind, event_count, body)
VALUES ($1, $2, $3, $4, 'scan', $5, $6)
ON CONFLICT (channel_id, scan_id) WHERE kind = 'scan' DO NOTHING;

-- name: InsertTestDelivery :one
INSERT INTO notification_deliveries (id, channel_id, kind, body, max_attempts)
VALUES ($1, $2, 'test', $3, 1)
RETURNING *;

-- name: ClaimDelivery :one
UPDATE notification_deliveries
SET state = 'SENDING', attempt = attempt + 1, lease_until = now() + interval '90 seconds'
WHERE id = (
    SELECT d.id FROM notification_deliveries d
    WHERE (d.state IN ('PENDING', 'FAILED') AND d.next_attempt_at <= now())
       OR (d.state = 'SENDING' AND d.lease_until < now())
    ORDER BY d.next_attempt_at
    FOR UPDATE SKIP LOCKED
    LIMIT 1)
RETURNING *;

-- name: MarkDeliveryDelivered :exec
UPDATE notification_deliveries
SET state = 'DELIVERED', delivered_at = now(), last_error = '', response_code = sqlc.narg(response_code), lease_until = NULL
WHERE id = sqlc.arg(id);

-- name: MarkDeliveryFailed :exec
UPDATE notification_deliveries
SET state = sqlc.arg(state), last_error = sqlc.arg(last_error), response_code = sqlc.narg(response_code),
    next_attempt_at = sqlc.arg(next_attempt_at), lease_until = NULL
WHERE id = sqlc.arg(id);

-- name: GetDelivery :one
SELECT * FROM notification_deliveries WHERE id = $1;

-- name: ListDeliveries :many
SELECT d.*, c.name AS channel_name, c.kind AS channel_kind, COALESCE(p.name, '')::text AS project_name
FROM notification_deliveries d
JOIN notification_channels c ON c.id = d.channel_id
LEFT JOIN projects p ON p.id = d.project_id
WHERE (sqlc.narg(before)::uuid IS NULL OR d.id < sqlc.narg(before)::uuid)
ORDER BY d.id DESC
LIMIT sqlc.arg(row_limit);

-- name: DeliveryStateCounts :one
SELECT count(*) FILTER (WHERE state = 'DELIVERED' AND created_at > now() - interval '24 hours')::int AS delivered_24h,
       count(*) FILTER (WHERE state IN ('FAILED', 'DEAD') AND created_at > now() - interval '24 hours')::int AS failed_24h,
       count(*) FILTER (WHERE state IN ('PENDING', 'SENDING'))::int AS pending
FROM notification_deliveries;
