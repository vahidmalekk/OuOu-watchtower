-- name: CountUsers :one
SELECT count(*) FROM users;

-- name: CountActiveAdmins :one
SELECT count(*) FROM users WHERE role = 'admin' AND status = 'active';

-- name: CreateUser :one
INSERT INTO users (id, email, display_name, password_hash, role)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: GetUserByEmail :one
SELECT * FROM users WHERE lower(email) = lower(sqlc.arg(email)::text);

-- name: GetUserByID :one
SELECT * FROM users WHERE id = $1;

-- name: GetUserForUpdate :one
SELECT * FROM users WHERE id = $1 FOR UPDATE;

-- name: ListUsers :many
SELECT * FROM users ORDER BY created_at, id;

-- name: UpdateUser :one
UPDATE users
SET display_name = $2, role = $3, status = $4, updated_at = now()
WHERE id = $1
RETURNING *;

-- name: UpdateUserPassword :exec
UPDATE users
SET password_hash = $2, password_changed_at = now(), updated_at = now()
WHERE id = $1;

-- name: RecordLoginFailure :one
UPDATE users SET failed_logins = failed_logins + 1 WHERE id = $1
RETURNING failed_logins;

-- name: SetUserLock :exec
UPDATE users SET locked_until = sqlc.arg(locked_until)::timestamptz WHERE id = sqlc.arg(id);

-- name: RecordLoginSuccess :exec
UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = now() WHERE id = $1;
