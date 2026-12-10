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

-- name: InsertAssetDelivery :execrows
-- One Telegram card for one newly found asset. send_at spaces the cards of a scan out, after its digest.
INSERT INTO notification_deliveries (id, channel_id, project_id, scan_id, kind, event_count, body, asset_id, format, next_attempt_at)
VALUES (sqlc.arg(id), sqlc.arg(channel_id), sqlc.arg(project_id), sqlc.arg(scan_id), 'asset', 1, sqlc.arg(body), sqlc.arg(asset_id)::uuid, 'html', sqlc.arg(send_at))
ON CONFLICT (channel_id, scan_id, asset_id) WHERE kind = 'asset' DO NOTHING;

-- name: GetAssetDelivery :one
-- One card as it was sent to a channel: the asset it is about and its text. The buttons under a card
-- carry the delivery's ID, so a press finds the very message it belongs to.
SELECT asset_id, body FROM notification_deliveries
WHERE id = sqlc.arg(id) AND channel_id = sqlc.arg(channel_id) AND kind = 'asset' AND asset_id IS NOT NULL;

-- name: AssetCardSent :one
-- Whether this channel was ever sent a card for the asset: only then may its chat ask for details.
SELECT EXISTS (SELECT 1 FROM notification_deliveries WHERE kind = 'asset' AND channel_id = sqlc.arg(channel_id) AND asset_id = sqlc.arg(asset_id)::uuid);

-- name: ProjectToolOn :one
-- Whether a project runs a tool: its own tool list allows it and the tool is switched on globally.
SELECT (COALESCE((SELECT pt.enabled FROM project_tools pt WHERE pt.project_id = sqlc.arg(project_id) AND pt.tool_id = sqlc.arg(tool_id)), true)
        AND COALESCE((SELECT t.enabled FROM tools t WHERE t.id = sqlc.arg(tool_id)), false))::bool AS is_on;

-- name: GetAssetCard :one
-- What a Telegram card shows about one host.
SELECT a.id, a.value, a.type, a.status, a.scope_status, p.name AS project_name, p.max_intrusiveness,
       COALESCE(hp.ips, '{}')::text[] AS ips,
       COALESCE(hp.cdn_checked, false)::bool AS cdn_checked,
       COALESCE(hp.cdn_name, '')::text AS cdn_name,
       (hp.http_checked_at IS NOT NULL)::bool AS http_checked,
       COALESCE(hp.http_up, false)::bool AS http_up,
       COALESCE(hp.http_status, 0)::int AS http_status,
       COALESCE(hp.http_title, '')::text AS http_title,
       COALESCE(hp.http_server, '')::text AS http_server,
       COALESCE(hp.tech, '{}')::text[] AS tech,
       COALESCE(hp.ports, '{}')::int[] AS ports,
       COALESCE(hp.vuln_status, '')::text AS vuln_status,
       COALESCE(hp.vuln_detail, '')::text AS vuln_detail,
       COALESCE(hp.port_services, '[]'::jsonb)::jsonb AS port_services,
       (hp.services_checked_at IS NOT NULL)::bool AS services_checked,
       -- Whether the project runs each checker: allowed by the project's own tool list and switched on globally.
       (COALESCE((SELECT pt.enabled FROM project_tools pt WHERE pt.project_id = p.id AND pt.tool_id = 'nuclei'), true)
        AND COALESCE((SELECT t.enabled FROM tools t WHERE t.id = 'nuclei'), false))::bool AS nuclei_on,
       (COALESCE((SELECT pt.enabled FROM project_tools pt WHERE pt.project_id = p.id AND pt.tool_id = 'nmap'), true)
        AND COALESCE((SELECT t.enabled FROM tools t WHERE t.id = 'nmap'), false))::bool AS nmap_on
FROM assets a
JOIN projects p ON p.id = a.project_id
LEFT JOIN host_profiles hp ON hp.asset_id = a.id
WHERE a.id = $1;

-- name: ListAssetOpenVulnerabilities :many
-- Open findings of one host that nobody has decided on, most severe first.
SELECT severity, name, template_id, matched_at
FROM vulnerabilities
WHERE asset_id = $1 AND status = 'open' AND triage = 'none'
ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low', 'info']::text[], severity), name, matched_at
LIMIT 200;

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
