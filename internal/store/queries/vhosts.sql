-- name: ListVHostNames :many
-- Every in-scope hostname of a project, resolving or not, with the addresses it currently points at.
SELECT a.id, a.type, a.value, a.generation, a.status, a.verification, COALESCE(hp.ips, '{}')::text[] AS ips
FROM assets a LEFT JOIN host_profiles hp ON hp.asset_id = a.id
WHERE a.project_id = $1 AND a.type IN ('root_domain', 'subdomain') AND a.scope_status = 'in_scope'
ORDER BY a.value;

-- name: UpsertVHost :exec
INSERT INTO host_vhosts (id, project_id, asset_id, ip, port, scheme, kind, status, title, bytes, scan_id)
VALUES (sqlc.arg(id), sqlc.arg(project_id), sqlc.arg(asset_id), sqlc.arg(ip), sqlc.arg(port), sqlc.arg(scheme), sqlc.arg(kind),
        sqlc.arg(status), sqlc.arg(title), sqlc.arg(bytes), sqlc.narg(scan_id))
ON CONFLICT (asset_id, ip, port) DO UPDATE
SET scheme = EXCLUDED.scheme, kind = EXCLUDED.kind, status = EXCLUDED.status, title = EXCLUDED.title, bytes = EXCLUDED.bytes,
    last_seen_at = now(), scan_id = EXCLUDED.scan_id;

-- name: DeleteStaleVHostsAt :execrows
-- After an address was checked completely: what it no longer answers for is gone.
DELETE FROM host_vhosts
WHERE project_id = sqlc.arg(project_id) AND ip = sqlc.arg(ip) AND port = sqlc.arg(port) AND scan_id IS DISTINCT FROM sqlc.narg(scan_id)::uuid;

-- name: DeleteVHostsNotAt :execrows
-- After every address was checked: results at addresses that are no longer checked are gone.
DELETE FROM host_vhosts
WHERE project_id = sqlc.arg(project_id) AND NOT ((ip || ':' || port::text) = ANY(sqlc.arg(addresses)::text[]));

-- name: ListAssetVHosts :many
SELECT ip, port, scheme, kind, status, title, bytes, first_seen_at, last_seen_at
FROM host_vhosts WHERE asset_id = $1 ORDER BY kind, ip, port;

-- name: CountProjectVHosts :one
SELECT count(*)::int FROM host_vhosts WHERE project_id = $1;
