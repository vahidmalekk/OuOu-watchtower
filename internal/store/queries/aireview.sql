-- name: RequestFindingReview :one
-- Asks for an AI opinion on a finding, replacing an earlier one. Returns no row while one is being written.
INSERT INTO ai_reviews (id, kind, project_id, vulnerability_id, provider, model, requested_by)
VALUES (sqlc.arg(id), 'finding', sqlc.arg(project_id), sqlc.arg(vulnerability_id), sqlc.arg(provider), sqlc.arg(model), sqlc.narg(requested_by))
ON CONFLICT (vulnerability_id) WHERE kind = 'finding' DO UPDATE
SET state = 'PENDING', verdict = '', content = '', error = '', provider = EXCLUDED.provider, model = EXCLUDED.model,
    input_tokens = NULL, output_tokens = NULL, requested_by = EXCLUDED.requested_by, requested_at = now(),
    lease_until = NULL, finished_at = NULL
WHERE ai_reviews.state NOT IN ('PENDING', 'RUNNING')
RETURNING *;

-- name: RequestServicesReview :one
INSERT INTO ai_reviews (id, kind, project_id, asset_id, provider, model, requested_by)
VALUES (sqlc.arg(id), 'services', sqlc.arg(project_id), sqlc.arg(asset_id), sqlc.arg(provider), sqlc.arg(model), sqlc.narg(requested_by))
ON CONFLICT (asset_id) WHERE kind = 'services' DO UPDATE
SET state = 'PENDING', verdict = '', content = '', error = '', provider = EXCLUDED.provider, model = EXCLUDED.model,
    input_tokens = NULL, output_tokens = NULL, requested_by = EXCLUDED.requested_by, requested_at = now(),
    lease_until = NULL, finished_at = NULL
WHERE ai_reviews.state NOT IN ('PENDING', 'RUNNING')
RETURNING *;

-- name: GetFindingReview :one
SELECT * FROM ai_reviews WHERE kind = 'finding' AND vulnerability_id = $1;

-- name: GetServicesReview :one
SELECT * FROM ai_reviews WHERE kind = 'services' AND asset_id = $1;

-- name: ListAIReviews :many
-- Which subjects have an opinion and what it says in one word, for badges in lists.
SELECT kind, COALESCE(vulnerability_id, asset_id)::uuid AS subject_id, state, verdict, requested_at
FROM ai_reviews
ORDER BY requested_at DESC
LIMIT 5000;

-- name: CountAIReviewsSince :one
SELECT count(*)::int FROM ai_reviews WHERE requested_by = sqlc.arg(user_id) AND requested_at > sqlc.arg(since);

-- name: ClaimAIReview :one
-- A worker takes one opinion to write. One whose worker stopped is taken again after its lease.
UPDATE ai_reviews
SET state = 'RUNNING', lease_until = now() + interval '240 seconds'
WHERE id = (
    SELECT r.id FROM ai_reviews r
    WHERE r.state = 'PENDING' OR (r.state = 'RUNNING' AND r.lease_until < now())
    ORDER BY r.requested_at
    FOR UPDATE SKIP LOCKED
    LIMIT 1)
RETURNING *;

-- name: FinishAIReview :exec
-- Stored only if nobody asked again while it was written.
UPDATE ai_reviews
SET state = sqlc.arg(state), verdict = sqlc.arg(verdict), content = sqlc.arg(content), error = sqlc.arg(error),
    input_tokens = sqlc.narg(input_tokens), output_tokens = sqlc.narg(output_tokens), lease_until = NULL, finished_at = now()
WHERE id = sqlc.arg(id) AND state = 'RUNNING' AND requested_at = sqlc.arg(requested_at);

-- name: ReleaseAIReview :exec
UPDATE ai_reviews SET state = 'PENDING', lease_until = NULL WHERE id = $1 AND state = 'RUNNING';

-- name: ReviewTemplate :one
-- What the template catalogue says about a Nuclei template.
SELECT category, protocol, verified, authors FROM nuclei_templates WHERE template_id = $1 ORDER BY path LIMIT 1;

-- name: CountVulnerabilitySightings :one
SELECT count(*)::int FROM vulnerability_sightings WHERE vulnerability_id = $1;

-- name: CountSameFindingInProject :one
-- On how many hosts of the project the same check reports the same thing. A check that fires on
-- nearly every host is often matching something generic.
SELECT count(DISTINCT asset_id)::int FROM vulnerabilities
WHERE project_id = sqlc.arg(project_id) AND template_id = sqlc.arg(template_id) AND matcher = sqlc.arg(matcher) AND status = 'open';
