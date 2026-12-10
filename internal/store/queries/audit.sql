-- name: InsertAuditLog :exec
INSERT INTO audit_logs (id, actor_user_id, actor_type, actor_label, action, object_type, object_id, outcome, ip, correlation_id, details)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11);

-- name: ListAuditLogs :many
-- IDs are UUIDv7, so ordering by id is ordering by time.
SELECT * FROM audit_logs
WHERE (sqlc.narg(before)::uuid IS NULL OR id < sqlc.narg(before)::uuid)
ORDER BY id DESC
LIMIT sqlc.arg(row_limit) OFFSET sqlc.arg(row_offset);

-- name: CountAuditLogs :one
SELECT count(*) FROM audit_logs;
