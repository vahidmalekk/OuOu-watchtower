-- name: EnsureTool :exec
INSERT INTO tools (id, enabled, config) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING;

-- name: ListTools :many
SELECT * FROM tools ORDER BY id;

-- name: GetTool :one
SELECT * FROM tools WHERE id = $1;

-- name: UpdateTool :one
UPDATE tools SET enabled = sqlc.arg(enabled), config = sqlc.arg(config), updated_at = now() WHERE id = sqlc.arg(id) RETURNING *;

-- name: UpsertWorker :exec
INSERT INTO workers (id, hostname, version, slots_total, cpus, memory_bytes)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (id) DO UPDATE SET hostname = EXCLUDED.hostname, version = EXCLUDED.version, slots_total = EXCLUDED.slots_total,
    cpus = EXCLUDED.cpus, memory_bytes = EXCLUDED.memory_bytes, started_at = now(), last_heartbeat_at = now(), slots_used = 0;

-- name: HeartbeatWorker :exec
UPDATE workers SET last_heartbeat_at = now(), slots_used = sqlc.arg(slots_used) WHERE id = sqlc.arg(id);

-- name: ListWorkers :many
SELECT * FROM workers ORDER BY last_heartbeat_at DESC;

-- name: DeleteStaleWorkers :exec
DELETE FROM workers WHERE last_heartbeat_at < now() - interval '1 hour';

-- name: UpsertToolStatus :exec
INSERT INTO tool_status (worker_id, tool_id, installed, version, error, details)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (worker_id, tool_id) DO UPDATE SET installed = EXCLUDED.installed, version = EXCLUDED.version,
    error = EXCLUDED.error, details = EXCLUDED.details, checked_at = now();

-- name: ListToolStatus :many
SELECT t.*, w.hostname, w.last_heartbeat_at FROM tool_status t JOIN workers w ON w.id = t.worker_id
WHERE w.last_heartbeat_at > now() - interval '2 minutes'
ORDER BY t.tool_id, t.worker_id;

-- name: UpsertCredential :exec
INSERT INTO credentials (id, provider, secret, key_count, hint, updated_by)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (provider) DO UPDATE SET secret = EXCLUDED.secret, key_count = EXCLUDED.key_count, hint = EXCLUDED.hint,
    updated_by = EXCLUDED.updated_by, updated_at = now();

-- name: ListCredentials :many
SELECT provider, key_count, hint, created_at, updated_at FROM credentials ORDER BY provider;

-- name: ListCredentialSecrets :many
SELECT provider, secret FROM credentials ORDER BY provider;

-- name: DeleteCredential :execrows
DELETE FROM credentials WHERE provider = $1;

-- name: GetWorkerSettings :one
SELECT * FROM worker_settings WHERE id;

-- name: SetWorkerSettings :exec
UPDATE worker_settings
SET max_concurrent_scans = sqlc.narg(max_concurrent_scans), cluster_max_running_scans = sqlc.narg(cluster_max_running_scans),
    max_tools_per_scan = sqlc.narg(max_tools_per_scan), max_hosts_per_scan = sqlc.narg(max_hosts_per_scan),
    tool_timeout_minutes = sqlc.narg(tool_timeout_minutes), scan_timeout_minutes = sqlc.narg(scan_timeout_minutes),
    updated_at = now(), updated_by = sqlc.narg(updated_by)
WHERE id;

-- name: SetWorkerSlots :exec
UPDATE workers SET slots_total = sqlc.arg(slots_total) WHERE id = sqlc.arg(id);
