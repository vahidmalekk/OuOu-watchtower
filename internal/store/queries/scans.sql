-- name: CreateScan :one
-- Returns no row when the project already has an active scan (partial unique index).
INSERT INTO scans (id, project_id, trigger, state, is_baseline, requested_by, timeout_seconds, max_attempts)
VALUES (sqlc.arg(id), sqlc.arg(project_id), sqlc.arg(trigger), 'QUEUED', sqlc.arg(is_baseline), sqlc.narg(requested_by),
        sqlc.arg(timeout_seconds), sqlc.arg(max_attempts))
ON CONFLICT (project_id) WHERE state IN ('QUEUED', 'RUNNING') DO NOTHING
RETURNING *;

-- name: ClaimScan :one
-- cancel_requested is not cleared: a cancel that was asked for while the scan's worker was already
-- gone still holds when the scan is claimed again, and the run that claims it ends it at once.
UPDATE scans
SET state = 'RUNNING', worker_id = sqlc.arg(worker_id)::text,
    lease_expires_at = now() + sqlc.arg(lease_seconds)::int * interval '1 second',
    attempt = attempt + 1, started_at = COALESCE(started_at, now())
WHERE id = (
    SELECT s.id FROM scans s
    WHERE s.state = 'QUEUED'
      AND (SELECT count(*) FROM scans r WHERE r.state = 'RUNNING') < sqlc.arg(max_running)::int
    ORDER BY s.priority DESC, s.created_at
    FOR UPDATE SKIP LOCKED
    LIMIT 1)
RETURNING *;

-- name: RenewScanLease :one
-- A run owns its scan as this worker in this attempt. The attempt is part of it because one worker
-- can hold the same scan twice: a run whose lease ran out, and the run that claimed the scan again.
UPDATE scans SET lease_expires_at = now() + sqlc.arg(lease_seconds)::int * interval '1 second'
WHERE id = sqlc.arg(id) AND worker_id = sqlc.arg(worker_id)::text AND attempt = sqlc.arg(attempt)::int AND state = 'RUNNING'
RETURNING cancel_requested;

-- name: SetScanStep :exec
UPDATE scans SET current_step = sqlc.arg(current_step) WHERE id = sqlc.arg(id);

-- name: FinishScan :execrows
UPDATE scans
SET state = sqlc.arg(state), finished_at = now(), error = sqlc.arg(error), stats = sqlc.arg(stats),
    lease_expires_at = NULL, current_step = ''
WHERE id = sqlc.arg(id) AND worker_id = sqlc.arg(worker_id)::text AND attempt = sqlc.arg(attempt)::int AND state = 'RUNNING';

-- name: ReleaseScan :execrows
-- Graceful shutdown: hand the scan back without consuming an attempt.
UPDATE scans
SET state = 'QUEUED', worker_id = NULL, lease_expires_at = NULL, attempt = GREATEST(attempt - 1, 0), current_step = ''
WHERE id = sqlc.arg(id) AND worker_id = sqlc.arg(worker_id)::text AND attempt = sqlc.arg(attempt)::int AND state = 'RUNNING';

-- name: RequeueExpiredScans :many
UPDATE scans
SET state = 'QUEUED', worker_id = NULL, lease_expires_at = NULL, current_step = ''
WHERE state = 'RUNNING' AND lease_expires_at < now() AND attempt < max_attempts
RETURNING id;

-- name: FailExpiredScans :many
UPDATE scans
SET state = 'FAILED', finished_at = now(), lease_expires_at = NULL, current_step = '',
    error = 'The worker running this scan stopped responding and the retry limit was reached.'
WHERE state = 'RUNNING' AND lease_expires_at < now() AND attempt >= max_attempts
RETURNING id, project_id;

-- name: RequestScanCancel :execrows
UPDATE scans SET cancel_requested = true WHERE id = $1 AND state = 'RUNNING';

-- name: GetScan :one
SELECT s.*, p.name AS project_name FROM scans s JOIN projects p ON p.id = s.project_id WHERE s.id = $1;

-- name: ListScans :many
SELECT s.*, p.name AS project_name,
       (SELECT count(*) FROM tool_executions t WHERE t.scan_id = s.id)::int AS tools_total,
       (SELECT count(*) FROM tool_executions t WHERE t.scan_id = s.id AND t.state NOT IN ('PENDING', 'RUNNING'))::int AS tools_done
FROM scans s JOIN projects p ON p.id = s.project_id
WHERE (sqlc.narg(project_id)::uuid IS NULL OR s.project_id = sqlc.narg(project_id)::uuid)
  AND (sqlc.narg(active_only)::boolean IS NOT TRUE OR s.state IN ('QUEUED', 'RUNNING'))
  AND (sqlc.narg(before)::uuid IS NULL OR s.id < sqlc.narg(before)::uuid)
ORDER BY s.id DESC
LIMIT sqlc.arg(row_limit) OFFSET sqlc.arg(row_offset);

-- name: CountScans :one
SELECT count(*) FROM scans s
WHERE (sqlc.narg(project_id)::uuid IS NULL OR s.project_id = sqlc.narg(project_id)::uuid)
  AND (sqlc.narg(active_only)::boolean IS NOT TRUE OR s.state IN ('QUEUED', 'RUNNING'));

-- name: ScanStateCounts :one
SELECT count(*) FILTER (WHERE state = 'QUEUED')::int AS queued,
       count(*) FILTER (WHERE state = 'RUNNING')::int AS running,
       count(*) FILTER (WHERE state IN ('FAILED', 'TIMED_OUT') AND finished_at > now() - interval '24 hours')::int AS failed_24h,
       count(*) FILTER (WHERE state IN ('COMPLETED', 'PARTIALLY_COMPLETED') AND finished_at > now() - interval '24 hours')::int AS completed_24h
FROM scans;

-- name: LastFinishedScan :one
SELECT s.*, p.name AS project_name FROM scans s JOIN projects p ON p.id = s.project_id
WHERE s.finished_at IS NOT NULL
  AND (sqlc.narg(project_id)::uuid IS NULL OR s.project_id = sqlc.narg(project_id)::uuid)
ORDER BY s.finished_at DESC
LIMIT 1;

-- name: InsertToolExecution :exec
INSERT INTO tool_executions (id, scan_id, seq, module_id, tool_id, input) VALUES ($1, $2, $3, $4, $5, $6);

-- name: DeleteToolExecutions :exec
DELETE FROM tool_executions WHERE scan_id = $1;

-- name: StartToolExecution :exec
UPDATE tool_executions SET state = 'RUNNING', started_at = now(), tool_version = sqlc.arg(tool_version) WHERE id = sqlc.arg(id);

-- name: BackdateToolExecution :exec
-- For a step that ran before its row existed: moves the start back by how long the step took.
UPDATE tool_executions SET started_at = now() - make_interval(secs => sqlc.arg(seconds)::float8) WHERE id = sqlc.arg(id);

-- name: FinishToolExecution :exec
UPDATE tool_executions
SET state = sqlc.arg(state), finished_at = now(), exit_code = sqlc.narg(exit_code), findings = sqlc.arg(findings),
    rejected = sqlc.arg(rejected), error = sqlc.arg(error), stderr_tail = sqlc.arg(stderr_tail), detail = sqlc.arg(detail)
WHERE id = sqlc.arg(id);

-- name: CloseOpenToolExecutions :exec
UPDATE tool_executions
SET state = sqlc.arg(state), finished_at = now(), detail = sqlc.arg(detail)
WHERE scan_id = sqlc.arg(scan_id) AND state IN ('PENDING', 'RUNNING');

-- name: ListToolExecutions :many
SELECT * FROM tool_executions WHERE scan_id = $1 ORDER BY seq;

-- name: ToolStats :many
SELECT tool_id,
       count(*)::int AS runs,
       count(*) FILTER (WHERE state = 'COMPLETED')::int AS succeeded,
       count(*) FILTER (WHERE state IN ('FAILED', 'TIMED_OUT'))::int AS failed,
       COALESCE(sum(findings), 0)::bigint AS findings,
       COALESCE(max(finished_at), 'epoch')::timestamptz AS last_run_at,
       COALESCE(max(finished_at) FILTER (WHERE state = 'COMPLETED'), 'epoch')::timestamptz AS last_success_at,
       COALESCE(avg(extract(epoch FROM finished_at - started_at)) FILTER (WHERE state = 'COMPLETED'), 0)::float8 AS avg_seconds
FROM tool_executions
WHERE state IN ('COMPLETED', 'FAILED', 'TIMED_OUT')
GROUP BY tool_id;

-- name: LastToolErrors :many
SELECT DISTINCT ON (tool_id) tool_id, state, error, stderr_tail, finished_at
FROM tool_executions
WHERE state IN ('FAILED', 'TIMED_OUT')
ORDER BY tool_id, id DESC;
