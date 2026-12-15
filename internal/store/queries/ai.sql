-- name: ListAIProviders :many
SELECT * FROM ai_providers ORDER BY provider;

-- name: GetAIProvider :one
SELECT * FROM ai_providers WHERE provider = $1;

-- name: UpdateAIProvider :exec
-- reset_check: the address or the key changed, so the last check no longer describes this
-- configuration. Clearing check_requested_at also makes a check that is still running drop its result.
-- A provider that is switched off stops being the default in the same statement.
UPDATE ai_providers
SET enabled = sqlc.arg(enabled), is_default = is_default AND sqlc.arg(enabled)::bool,
    base_url = sqlc.arg(base_url), model = sqlc.arg(model),
    check_state        = CASE WHEN sqlc.arg(reset_check)::bool THEN 'NONE' ELSE check_state END,
    check_requested_at = CASE WHEN sqlc.arg(reset_check)::bool THEN NULL ELSE check_requested_at END,
    check_detail       = CASE WHEN sqlc.arg(reset_check)::bool THEN '' ELSE check_detail END,
    models             = CASE WHEN sqlc.arg(reset_check)::bool THEN '[]'::jsonb ELSE models END,
    updated_by = sqlc.narg(updated_by), updated_at = now()
WHERE provider = sqlc.arg(provider);

-- name: SetAIProviderSecret :exec
UPDATE ai_providers SET secret = sqlc.arg(secret), hint = sqlc.arg(hint), updated_at = now()
WHERE provider = sqlc.arg(provider);

-- name: ClearAIDefault :exec
UPDATE ai_providers SET is_default = false WHERE is_default AND provider <> sqlc.arg(provider);

-- name: SetAIDefault :exec
UPDATE ai_providers SET is_default = sqlc.arg(is_default) WHERE provider = sqlc.arg(provider);

-- name: ResetAIProvider :execrows
-- Forget everything stored for a provider: key, address, model and check result.
UPDATE ai_providers
SET enabled = false, is_default = false, base_url = '', model = '', secret = NULL, hint = '',
    check_state = 'NONE', check_requested_at = NULL, check_lease_until = NULL, checked_at = NULL,
    check_detail = '', models = '[]'::jsonb, updated_by = sqlc.narg(updated_by), updated_at = now()
WHERE provider = sqlc.arg(provider)
  AND (secret IS NOT NULL OR base_url <> '' OR model <> '' OR enabled OR check_state <> 'NONE');

-- name: RequestAICheck :one
UPDATE ai_providers
SET check_state = 'PENDING', check_requested_at = now(), check_lease_until = NULL, check_detail = ''
WHERE provider = $1
RETURNING check_requested_at;

-- name: ClaimAICheck :one
-- A worker takes one queued check. A check whose worker stopped is taken again after its lease.
UPDATE ai_providers
SET check_state = 'RUNNING', check_lease_until = now() + interval '90 seconds'
WHERE provider = (
    SELECT a.provider FROM ai_providers a
    WHERE a.check_state = 'PENDING' OR (a.check_state = 'RUNNING' AND a.check_lease_until < now())
    ORDER BY a.check_requested_at
    FOR UPDATE SKIP LOCKED
    LIMIT 1)
RETURNING *;

-- name: FinishAICheck :exec
-- Stored only if nobody changed the configuration or asked again while the check ran.
UPDATE ai_providers
SET check_state = sqlc.arg(check_state), check_detail = sqlc.arg(check_detail), models = sqlc.arg(models),
    checked_at = now(), check_lease_until = NULL
WHERE provider = sqlc.arg(provider) AND check_requested_at = sqlc.arg(check_requested_at) AND check_state = 'RUNNING';
