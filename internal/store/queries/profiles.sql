-- name: UpsertHostAddresses :exec
INSERT INTO host_profiles (asset_id, project_id, ips, cdn_checked, cdn_name)
VALUES (sqlc.arg(asset_id), sqlc.arg(project_id), sqlc.arg(ips), sqlc.arg(cdn_checked), sqlc.arg(cdn_name))
ON CONFLICT (asset_id) DO UPDATE
SET ips = EXCLUDED.ips,
    cdn_checked = host_profiles.cdn_checked OR EXCLUDED.cdn_checked,
    cdn_name = CASE WHEN EXCLUDED.cdn_checked THEN EXCLUDED.cdn_name ELSE host_profiles.cdn_name END,
    updated_at = now();

-- name: GetHostProfile :one
SELECT * FROM host_profiles WHERE asset_id = $1;

-- name: SetHostHTTP :exec
UPDATE host_profiles
SET http_checked_at = now(), http_up = sqlc.arg(http_up), http_status = sqlc.narg(http_status), http_url = sqlc.arg(http_url),
    http_title = sqlc.arg(http_title), http_server = sqlc.arg(http_server), http_endpoints = sqlc.arg(http_endpoints),
    tech = sqlc.arg(tech), services = sqlc.arg(services),
    cdn_checked = cdn_checked OR sqlc.arg(cdn_seen)::boolean,
    cdn_name = CASE WHEN sqlc.arg(cdn_seen)::boolean AND sqlc.arg(cdn_name)::text <> '' THEN sqlc.arg(cdn_name)::text ELSE cdn_name END,
    http_misses = 0, updated_at = now()
WHERE asset_id = sqlc.arg(asset_id);

-- name: MissHostHTTP :exec
-- A host that answered before did not answer in this scan. What is stored about its last answer
-- stays as it is until enough scans in a row have gone without one.
UPDATE host_profiles SET http_misses = http_misses + 1, updated_at = now() WHERE asset_id = sqlc.arg(asset_id);

-- name: SetHostPorts :exec
UPDATE host_profiles
SET ports_checked_at = now(), ports_skipped = '', ports = sqlc.arg(ports), services = sqlc.arg(services),
    port_misses = sqlc.arg(port_misses), updated_at = now()
WHERE asset_id = sqlc.arg(asset_id);

-- name: SetHostPortServices :exec
-- The service scan's result for a host: what runs on its non-web ports. services is the host's list
-- of filter names with the identified protocols added.
UPDATE host_profiles
SET port_services = sqlc.arg(port_services), services_checked_at = now(), services = sqlc.arg(services), updated_at = now()
WHERE asset_id = sqlc.arg(asset_id);

-- name: SetHostPortsSkipped :exec
UPDATE host_profiles SET ports_skipped = sqlc.arg(reason), updated_at = now() WHERE asset_id = sqlc.arg(asset_id);

-- name: ListProbeHosts :many
SELECT a.id, a.type, a.value, a.generation, hp.ips, hp.cdn_checked, hp.cdn_name, hp.http_checked_at, hp.http_up, hp.http_status,
       hp.ports_checked_at, hp.ports, hp.tech, hp.services, hp.http_url, hp.http_endpoints, hp.http_server,
       hp.port_misses, hp.http_misses
FROM assets a JOIN host_profiles hp ON hp.asset_id = a.id
WHERE a.project_id = $1 AND a.type IN ('root_domain', 'subdomain', 'ip_address') AND a.scope_status = 'in_scope'
  AND a.status = 'active' AND a.verification = 'verified' AND cardinality(hp.ips) > 0
ORDER BY a.value;

-- name: ListServiceFacets :many
SELECT s.name::text AS name, count(*)::int AS hosts
FROM host_profiles hp JOIN assets a ON a.id = hp.asset_id, unnest(hp.services) AS s(name)
WHERE a.status = 'active' AND (sqlc.narg(project_id)::uuid IS NULL OR hp.project_id = sqlc.narg(project_id)::uuid)
GROUP BY s.name
ORDER BY 2 DESC, 1
LIMIT 200;
