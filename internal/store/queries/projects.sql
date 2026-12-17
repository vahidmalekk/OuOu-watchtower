-- name: CreateProject :one
INSERT INTO projects (id, name, slug, description, tags, timezone, max_intrusiveness, scan_interval_seconds, next_scan_at,
                      inactive_after_misses, notify_baseline, created_by)
VALUES (sqlc.arg(id), sqlc.arg(name), sqlc.arg(slug), sqlc.arg(description), sqlc.arg(tags), sqlc.arg(timezone),
        sqlc.arg(max_intrusiveness), sqlc.narg(scan_interval_seconds), sqlc.narg(next_scan_at),
        sqlc.arg(inactive_after_misses), sqlc.arg(notify_baseline), sqlc.narg(created_by))
RETURNING *;

-- name: UpdateProject :one
UPDATE projects
SET name = sqlc.arg(name), description = sqlc.arg(description), tags = sqlc.arg(tags), timezone = sqlc.arg(timezone),
    status = sqlc.arg(status), max_intrusiveness = sqlc.arg(max_intrusiveness),
    scan_interval_seconds = sqlc.narg(scan_interval_seconds), next_scan_at = sqlc.narg(next_scan_at),
    inactive_after_misses = sqlc.arg(inactive_after_misses), notify_baseline = sqlc.arg(notify_baseline), updated_at = now()
WHERE id = sqlc.arg(id)
RETURNING *;

-- name: GetProject :one
SELECT * FROM projects WHERE id = $1;

-- name: ListProjects :many
SELECT * FROM projects ORDER BY (status = 'archived'), lower(name), id;

-- name: CountProjects :one
SELECT count(*) AS total, count(*) FILTER (WHERE status = 'active') AS active FROM projects;

-- name: ListDueProjects :many
SELECT * FROM projects
WHERE status = 'active' AND scan_interval_seconds IS NOT NULL AND next_scan_at <= now()
ORDER BY next_scan_at
LIMIT 50
FOR UPDATE SKIP LOCKED;

-- name: SetProjectNextScan :exec
UPDATE projects SET next_scan_at = sqlc.narg(next_scan_at) WHERE id = sqlc.arg(id);

-- name: MarkProjectScanned :exec
UPDATE projects SET last_scan_at = now(), baseline_done = baseline_done OR sqlc.arg(baseline_done)::boolean WHERE id = sqlc.arg(id);

-- name: NextScheduledScan :one
SELECT COALESCE(min(next_scan_at), 'epoch')::timestamptz AS next_scan_at FROM projects
WHERE status = 'active' AND scan_interval_seconds IS NOT NULL AND next_scan_at IS NOT NULL;

-- name: DeleteTargets :exec
DELETE FROM targets WHERE project_id = $1;

-- name: InsertTarget :exec
INSERT INTO targets (id, project_id, type, value, include_subdomains) VALUES ($1, $2, $3, $4, $5);

-- name: InsertTargetIfAbsent :execrows
-- For adding one target inside a transaction: a duplicate is not an error, and must not be one,
-- because PostgreSQL ends a transaction at the first error in it.
INSERT INTO targets (id, project_id, type, value, include_subdomains) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (project_id, type, value) DO NOTHING;

-- name: ListTargets :many
SELECT * FROM targets WHERE project_id = $1 ORDER BY type, value;

-- name: DeleteExclusions :exec
DELETE FROM scope_exclusions WHERE project_id = $1;

-- name: InsertExclusion :exec
INSERT INTO scope_exclusions (id, project_id, kind, value) VALUES ($1, $2, $3, $4);

-- name: ListExclusions :many
SELECT * FROM scope_exclusions WHERE project_id = $1 ORDER BY kind, value;

-- name: DeleteProjectTools :exec
DELETE FROM project_tools WHERE project_id = $1;

-- name: InsertProjectTool :exec
INSERT INTO project_tools (project_id, tool_id, enabled) VALUES ($1, $2, $3);

-- name: ListProjectTools :many
SELECT * FROM project_tools WHERE project_id = $1 ORDER BY tool_id;
