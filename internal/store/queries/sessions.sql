-- name: CreateSession :exec
INSERT INTO sessions (id, user_id, token_hash, csrf_token, idle_expires_at, absolute_expires_at, ip, user_agent)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: GetActiveSessionByTokenHash :one
SELECT * FROM sessions
WHERE token_hash = $1
  AND revoked_at IS NULL
  AND idle_expires_at > now()
  AND absolute_expires_at > now();

-- name: TouchSession :exec
UPDATE sessions
SET last_seen_at = now(),
    idle_expires_at = LEAST(sqlc.arg(idle_expires_at)::timestamptz, absolute_expires_at)
WHERE id = sqlc.arg(id) AND last_seen_at < now() - interval '1 minute';

-- name: RevokeSession :exec
UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL;

-- name: RevokeOtherUserSessions :exec
UPDATE sessions SET revoked_at = now()
WHERE user_id = sqlc.arg(user_id) AND id <> sqlc.arg(keep_id) AND revoked_at IS NULL;

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions
WHERE absolute_expires_at < now() - interval '1 day'
   OR idle_expires_at < now() - interval '1 day'
   OR revoked_at < now() - interval '1 day';

-- name: CreateAPIToken :one
INSERT INTO api_tokens (id, user_id, name, prefix, token_hash, expires_at)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: GetActiveAPITokenByHash :one
SELECT * FROM api_tokens
WHERE token_hash = $1
  AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now());

-- name: TouchAPIToken :exec
UPDATE api_tokens SET last_used_at = now()
WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute');

-- name: ListAPITokensByUser :many
SELECT * FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at DESC, id DESC;

-- name: CountAPITokensByUser :one
SELECT count(*) FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL;

-- name: RevokeAPIToken :execrows
UPDATE api_tokens SET revoked_at = now()
WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id) AND revoked_at IS NULL;

-- name: RevokeUserAPITokens :exec
UPDATE api_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL;
