-- name: GetAssetByKey :one
SELECT * FROM assets WHERE project_id = $1 AND type = $2 AND value = $3;

-- name: InsertAsset :one
INSERT INTO assets (id, project_id, type, value, root_domain, scope_status, first_scan_id, attributes)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (project_id, type, value) DO UPDATE SET last_seen_at = now()
RETURNING *;

-- name: TouchAsset :exec
UPDATE assets SET last_seen_at = now(), scope_status = sqlc.arg(scope_status) WHERE id = sqlc.arg(id);

-- name: SetAssetAttributes :exec
UPDATE assets SET attributes = sqlc.arg(attributes) WHERE id = sqlc.arg(id);

-- name: MarkAssetVerified :exec
UPDATE assets SET verification = 'verified', last_verified_at = now(), missed_checks = 0 WHERE id = $1;

-- name: ReactivateAsset :exec
UPDATE assets SET status = 'active', generation = generation + 1, missed_checks = 0, last_seen_at = now() WHERE id = $1;

-- name: IncrementAssetMiss :one
UPDATE assets SET missed_checks = missed_checks + 1 WHERE id = $1 RETURNING missed_checks;

-- name: DeactivateAsset :exec
UPDATE assets SET status = 'inactive', generation = generation + 1 WHERE id = $1;

-- name: UpsertAssetSource :exec
INSERT INTO asset_sources (asset_id, tool_id, provider) VALUES ($1, $2, $3)
ON CONFLICT (asset_id, tool_id, provider)
DO UPDATE SET last_seen_at = now(), observation_count = asset_sources.observation_count + 1;

-- name: UpsertRelationship :exec
INSERT INTO asset_relationships (from_asset_id, to_asset_id, type) VALUES ($1, $2, $3)
ON CONFLICT (from_asset_id, to_asset_id, type) DO UPDATE SET last_seen_at = now();

-- name: InsertObservation :exec
INSERT INTO observations (id, project_id, scan_id, tool_execution_id, asset_id, tool_id, provider, attributes)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: ListResolvableHosts :many
-- cdn_name is the CDN or WAF the host was behind at the previous resolution ('' = none or unknown).
SELECT a.id, a.type, a.value, a.root_domain, a.status, a.verification, a.missed_checks, a.generation, a.attributes,
       COALESCE(hp.cdn_name, '')::text AS cdn_name
FROM assets a LEFT JOIN host_profiles hp ON hp.asset_id = a.id
WHERE a.project_id = $1 AND a.type IN ('root_domain', 'subdomain') AND a.scope_status = 'in_scope'
ORDER BY a.value;

-- name: ListDNSRecordsForHost :many
SELECT * FROM assets
WHERE project_id = sqlc.arg(project_id) AND type = 'dns_record' AND attributes ->> 'host' = sqlc.arg(host)::text;

-- name: ListAssets :many
SELECT a.*, p.name AS project_name,
       COALESCE((SELECT array_agg(DISTINCT s.tool_id ORDER BY s.tool_id) FROM asset_sources s WHERE s.asset_id = a.id), '{}')::text[] AS tools,
       (hp.asset_id IS NOT NULL)::boolean AS has_profile,
       COALESCE(hp.ips, '{}')::text[] AS ips,
       COALESCE(hp.cdn_checked, false)::boolean AS cdn_checked,
       COALESCE(hp.cdn_name, '')::text AS cdn_name,
       hp.http_checked_at AS http_checked_at,
       COALESCE(hp.http_up, false)::boolean AS http_up,
       COALESCE(hp.http_status, 0)::int AS http_status,
       COALESCE(hp.http_url, '')::text AS http_url,
       COALESCE(hp.http_title, '')::text AS http_title,
       COALESCE(hp.http_server, '')::text AS http_server,
       hp.ports_checked_at AS ports_checked_at,
       COALESCE(hp.ports_skipped, '')::text AS ports_skipped,
       COALESCE(hp.ports, '{}')::int[] AS ports,
       COALESCE(hp.tech, '{}')::text[] AS tech,
       COALESCE(hp.services, '{}')::text[] AS services
FROM assets a JOIN projects p ON p.id = a.project_id LEFT JOIN host_profiles hp ON hp.asset_id = a.id
WHERE (sqlc.narg(project_id)::uuid IS NULL OR a.project_id = sqlc.narg(project_id)::uuid)
  AND (sqlc.narg(type)::text IS NULL OR a.type = sqlc.narg(type)::text
       OR (sqlc.narg(type)::text = 'host' AND (a.type IN ('root_domain', 'subdomain')
           OR (a.type = 'ip_address' AND EXISTS (SELECT 1 FROM host_profiles h WHERE h.asset_id = a.id)))))
  AND (sqlc.narg(status)::text IS NULL OR a.status = sqlc.narg(status)::text)
  AND (sqlc.narg(scope_status)::text IS NULL OR a.scope_status = sqlc.narg(scope_status)::text)
  AND (sqlc.narg(verification)::text IS NULL OR a.verification = sqlc.narg(verification)::text)
  AND (sqlc.narg(search)::text IS NULL OR a.value ILIKE '%' || sqlc.narg(search)::text || '%'
       OR sqlc.narg(search)::text = ANY (hp.ips))
  AND (sqlc.narg(tool)::text IS NULL OR EXISTS (SELECT 1 FROM asset_sources s WHERE s.asset_id = a.id AND s.tool_id = sqlc.narg(tool)::text))
  AND (sqlc.narg(seen_since)::timestamptz IS NULL OR a.first_seen_at >= sqlc.narg(seen_since)::timestamptz)
  AND (sqlc.narg(service)::text IS NULL OR sqlc.narg(service)::text = ANY (hp.services))
  AND (sqlc.narg(port)::int IS NULL OR sqlc.narg(port)::int = ANY (hp.ports))
  AND (sqlc.narg(cdn)::boolean IS NULL OR (hp.cdn_checked AND (hp.cdn_name <> '') = sqlc.narg(cdn)::boolean))
  AND (sqlc.narg(http_up)::boolean IS NULL OR hp.http_up = sqlc.narg(http_up)::boolean)
  AND (sqlc.narg(http_status_re)::text IS NULL OR (hp.http_up AND hp.http_status::text ~ sqlc.narg(http_status_re)::text))
  AND (sqlc.narg(before)::uuid IS NULL OR a.id < sqlc.narg(before)::uuid)
ORDER BY a.id DESC
LIMIT sqlc.arg(row_limit) OFFSET sqlc.arg(row_offset);

-- name: CountAssets :one
SELECT count(*) FROM assets a LEFT JOIN host_profiles hp ON hp.asset_id = a.id
WHERE (sqlc.narg(project_id)::uuid IS NULL OR a.project_id = sqlc.narg(project_id)::uuid)
  AND (sqlc.narg(type)::text IS NULL OR a.type = sqlc.narg(type)::text
       OR (sqlc.narg(type)::text = 'host' AND (a.type IN ('root_domain', 'subdomain')
           OR (a.type = 'ip_address' AND EXISTS (SELECT 1 FROM host_profiles h WHERE h.asset_id = a.id)))))
  AND (sqlc.narg(status)::text IS NULL OR a.status = sqlc.narg(status)::text)
  AND (sqlc.narg(scope_status)::text IS NULL OR a.scope_status = sqlc.narg(scope_status)::text)
  AND (sqlc.narg(verification)::text IS NULL OR a.verification = sqlc.narg(verification)::text)
  AND (sqlc.narg(search)::text IS NULL OR a.value ILIKE '%' || sqlc.narg(search)::text || '%'
       OR sqlc.narg(search)::text = ANY (hp.ips))
  AND (sqlc.narg(tool)::text IS NULL OR EXISTS (SELECT 1 FROM asset_sources s WHERE s.asset_id = a.id AND s.tool_id = sqlc.narg(tool)::text))
  AND (sqlc.narg(seen_since)::timestamptz IS NULL OR a.first_seen_at >= sqlc.narg(seen_since)::timestamptz)
  AND (sqlc.narg(service)::text IS NULL OR sqlc.narg(service)::text = ANY (hp.services))
  AND (sqlc.narg(port)::int IS NULL OR sqlc.narg(port)::int = ANY (hp.ports))
  AND (sqlc.narg(cdn)::boolean IS NULL OR (hp.cdn_checked AND (hp.cdn_name <> '') = sqlc.narg(cdn)::boolean))
  AND (sqlc.narg(http_up)::boolean IS NULL OR hp.http_up = sqlc.narg(http_up)::boolean)
  AND (sqlc.narg(http_status_re)::text IS NULL OR (hp.http_up AND hp.http_status::text ~ sqlc.narg(http_status_re)::text));

-- name: GetAsset :one
SELECT a.*, p.name AS project_name FROM assets a JOIN projects p ON p.id = a.project_id WHERE a.id = $1;

-- name: ListAssetSources :many
SELECT * FROM asset_sources WHERE asset_id = $1 ORDER BY first_seen_at, tool_id, provider;

-- name: ListAssetRelations :many
SELECT r.type AS relation, 'outgoing'::text AS direction, a.id, a.type, a.value, a.status, a.scope_status, r.first_seen_at, r.last_seen_at
FROM asset_relationships r JOIN assets a ON a.id = r.to_asset_id
WHERE r.from_asset_id = sqlc.arg(asset_id)
UNION ALL
SELECT r.type AS relation, 'incoming'::text AS direction, a.id, a.type, a.value, a.status, a.scope_status, r.first_seen_at, r.last_seen_at
FROM asset_relationships r JOIN assets a ON a.id = r.from_asset_id
WHERE r.to_asset_id = sqlc.arg(asset_id)
ORDER BY 5
LIMIT 200;

-- name: ListAssetObservations :many
SELECT id, scan_id, tool_id, provider, observed_at, attributes FROM observations
WHERE asset_id = $1 ORDER BY id DESC LIMIT 50;

-- name: AssetSummary :many
SELECT type, status, verification, scope_status, count(*)::int AS total
FROM assets
WHERE (sqlc.narg(project_id)::uuid IS NULL OR project_id = sqlc.narg(project_id)::uuid)
GROUP BY type, status, verification, scope_status;

-- name: AssetGrowth :many
-- Subdomains first seen per day. What a project's first scan finds is its starting point, not
-- something new, so those are left out.
-- One row per day and project, so the chart can say whose they are.
SELECT date_trunc('day', a.first_seen_at)::timestamptz AS day, p.id AS project_id, p.name AS project_name, count(*)::int AS total
FROM assets a JOIN projects p ON p.id = a.project_id LEFT JOIN scans s ON s.id = a.first_scan_id
WHERE a.type = 'subdomain' AND a.first_seen_at > now() - interval '30 days'
  AND NOT COALESCE(s.is_baseline, false)
  AND (sqlc.narg(project_id)::uuid IS NULL OR a.project_id = sqlc.narg(project_id)::uuid)
GROUP BY 1, 2, 3 ORDER BY 1, 4 DESC, 3;

-- name: PortGrowth :many
-- Newly open ports per day and project: ports that opened on a host whose ports had been scanned
-- before. What a host's first port scan finds is its starting point and raises no such event.
SELECT date_trunc('day', e.occurred_at)::timestamptz AS day, p.id AS project_id, p.name AS project_name, count(*)::int AS total
FROM events e JOIN projects p ON p.id = e.project_id
WHERE e.type = 'PORT_OPENED' AND e.baseline = false AND e.occurred_at > now() - interval '30 days'
GROUP BY 1, 2, 3 ORDER BY 1, 4 DESC, 3;

-- name: SourceDistribution :many
SELECT s.tool_id, count(DISTINCT s.asset_id)::int AS assets
FROM asset_sources s JOIN assets a ON a.id = s.asset_id
WHERE a.type = 'subdomain' AND (sqlc.narg(project_id)::uuid IS NULL OR a.project_id = sqlc.narg(project_id)::uuid)
GROUP BY s.tool_id ORDER BY 2 DESC;

-- name: InsertEvent :execrows
INSERT INTO events (id, project_id, type, severity, asset_id, scan_id, summary, previous, current, source, baseline, dedup_key)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
ON CONFLICT (project_id, dedup_key) DO NOTHING;

-- name: ListEvents :many
SELECT e.*, p.name AS project_name, COALESCE(a.value, '')::text AS asset_value, COALESCE(a.type, '')::text AS asset_type
FROM events e JOIN projects p ON p.id = e.project_id LEFT JOIN assets a ON a.id = e.asset_id
WHERE (sqlc.narg(project_id)::uuid IS NULL OR e.project_id = sqlc.narg(project_id)::uuid)
  AND (sqlc.narg(type)::text IS NULL OR e.type = sqlc.narg(type)::text)
  AND (sqlc.narg(scan_id)::uuid IS NULL OR e.scan_id = sqlc.narg(scan_id)::uuid)
  AND (sqlc.narg(asset_id)::uuid IS NULL OR e.asset_id = sqlc.narg(asset_id)::uuid)
  AND (sqlc.narg(before)::uuid IS NULL OR e.id < sqlc.narg(before)::uuid)
ORDER BY e.id DESC
LIMIT sqlc.arg(row_limit) OFFSET sqlc.arg(row_offset);

-- name: CountEvents :one
SELECT count(*) FROM events e
WHERE (sqlc.narg(project_id)::uuid IS NULL OR e.project_id = sqlc.narg(project_id)::uuid)
  AND (sqlc.narg(type)::text IS NULL OR e.type = sqlc.narg(type)::text)
  AND (sqlc.narg(scan_id)::uuid IS NULL OR e.scan_id = sqlc.narg(scan_id)::uuid)
  AND (sqlc.narg(asset_id)::uuid IS NULL OR e.asset_id = sqlc.narg(asset_id)::uuid);

-- name: ListAlerts :many
-- Alerts are the events of the given types that happened after a project's first scan. An address
-- change is an alert only when it brought an address the host did not have before. closed selects
-- the alerts someone has closed (the history) instead of the open ones.
SELECT e.id, e.project_id, e.type, e.severity, e.asset_id, e.scan_id, e.occurred_at, e.summary, e.previous, e.current,
       p.name AS project_name, COALESCE(a.value, '')::text AS asset_value, COALESCE(a.type, '')::text AS asset_type,
       c.closed_at, COALESCE(c.reason, '')::text AS close_reason,
       COALESCE(NULLIF(u.display_name, ''), u.email, '')::text AS closed_by_name
FROM events e JOIN projects p ON p.id = e.project_id LEFT JOIN assets a ON a.id = e.asset_id
     LEFT JOIN alert_closures c ON c.event_id = e.id LEFT JOIN users u ON u.id = c.closed_by
WHERE e.baseline = false
  AND e.type = ANY(sqlc.arg(types)::text[])
  AND (e.type <> 'IP_ADDRESS_CHANGED'
       OR NOT COALESCE(e.current -> 'addresses', '[]'::jsonb) <@ COALESCE(e.previous -> 'addresses', '[]'::jsonb))
  AND (c.event_id IS NOT NULL) = sqlc.arg(closed)::bool
  AND (sqlc.narg(project_id)::uuid IS NULL OR e.project_id = sqlc.narg(project_id)::uuid)
  AND (sqlc.narg(before)::uuid IS NULL OR e.id < sqlc.narg(before)::uuid)
ORDER BY e.id DESC
LIMIT sqlc.arg(row_limit) OFFSET sqlc.arg(row_offset);

-- name: CountAlerts :many
-- Open alerts per type; closed counts the closed ones of the same type.
SELECT e.type,
       (count(*) FILTER (WHERE c.event_id IS NULL AND e.occurred_at > now() - interval '24 hours'))::int AS last_day,
       (count(*) FILTER (WHERE c.event_id IS NULL AND e.occurred_at > now() - interval '7 days'))::int AS last_week,
       (count(*) FILTER (WHERE c.event_id IS NULL))::int AS total,
       (count(*) FILTER (WHERE c.event_id IS NOT NULL))::int AS closed
FROM events e LEFT JOIN alert_closures c ON c.event_id = e.id
WHERE e.baseline = false
  AND e.type = ANY(sqlc.arg(types)::text[])
  AND (e.type <> 'IP_ADDRESS_CHANGED'
       OR NOT COALESCE(e.current -> 'addresses', '[]'::jsonb) <@ COALESCE(e.previous -> 'addresses', '[]'::jsonb))
  AND (sqlc.narg(project_id)::uuid IS NULL OR e.project_id = sqlc.narg(project_id)::uuid)
GROUP BY e.type;

-- name: GetAlert :one
-- One alert by its event, or no row when the event is not an alert.
SELECT e.id, e.type, e.summary, e.project_id, (c.event_id IS NOT NULL)::bool AS closed
FROM events e LEFT JOIN alert_closures c ON c.event_id = e.id
WHERE e.id = sqlc.arg(id) AND e.baseline = false
  AND e.type = ANY(sqlc.arg(types)::text[])
  AND (e.type <> 'IP_ADDRESS_CHANGED'
       OR NOT COALESCE(e.current -> 'addresses', '[]'::jsonb) <@ COALESCE(e.previous -> 'addresses', '[]'::jsonb));

-- name: CloseAlert :execrows
INSERT INTO alert_closures (event_id, closed_by, reason) VALUES (sqlc.arg(event_id), sqlc.narg(closed_by), sqlc.arg(reason))
ON CONFLICT (event_id) DO NOTHING;

-- name: ReopenAlert :execrows
DELETE FROM alert_closures WHERE event_id = $1;

-- name: CountRecentEvents :one
SELECT count(*)::int FROM events WHERE occurred_at > now() - interval '24 hours' AND baseline = false AND type NOT LIKE 'SCAN_%';

-- name: ListHostScopes :many
SELECT id, value, scope_status FROM assets
WHERE project_id = $1 AND type IN ('root_domain', 'subdomain');

-- name: SetAssetScope :exec
UPDATE assets SET scope_status = sqlc.arg(scope_status) WHERE id = sqlc.arg(id);
