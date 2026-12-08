-- name: UpsertScreenshot :exec
INSERT INTO host_screenshots (asset_id, project_id, url, image, bytes, taken_at, scan_id, tried_at, error)
VALUES (sqlc.arg(asset_id), sqlc.arg(project_id), sqlc.arg(url), sqlc.arg(image), sqlc.arg(bytes), now(), sqlc.narg(scan_id), now(), '')
ON CONFLICT (asset_id) DO UPDATE
SET url = EXCLUDED.url, image = EXCLUDED.image, bytes = EXCLUDED.bytes, taken_at = now(), scan_id = EXCLUDED.scan_id, tried_at = now(), error = '';

-- name: SetScreenshotError :exec
-- A failed attempt: the earlier picture, if any, stays.
INSERT INTO host_screenshots (asset_id, project_id, url, tried_at, error)
VALUES (sqlc.arg(asset_id), sqlc.arg(project_id), sqlc.arg(url), now(), sqlc.arg(error))
ON CONFLICT (asset_id) DO UPDATE SET tried_at = now(), error = EXCLUDED.error;

-- name: ListScreenshotAges :many
SELECT asset_id, taken_at, tried_at, (image IS NOT NULL)::bool AS has_image FROM host_screenshots WHERE project_id = $1;

-- name: GetScreenshot :one
SELECT s.asset_id, s.url, s.image, s.taken_at FROM host_screenshots s WHERE s.asset_id = $1 AND s.image IS NOT NULL;

-- name: GetScreenshotInfo :one
SELECT s.url, s.taken_at, s.tried_at, s.error, (s.image IS NOT NULL)::bool AS has_image FROM host_screenshots s WHERE s.asset_id = $1;

-- name: ListScreenshots :many
-- The gallery: hosts that have a picture, newest first.
SELECT a.id, a.value, a.status, p.id AS project_id, p.name AS project_name, s.url, s.taken_at, s.bytes,
       COALESCE(hp.http_status, 0)::int AS http_status, COALESCE(hp.http_title, '')::text AS http_title
FROM host_screenshots s
JOIN assets a ON a.id = s.asset_id
JOIN projects p ON p.id = s.project_id
LEFT JOIN host_profiles hp ON hp.asset_id = a.id
WHERE s.image IS NOT NULL
  AND (sqlc.narg(project_id)::uuid IS NULL OR s.project_id = sqlc.narg(project_id)::uuid)
  AND (sqlc.narg(search)::text IS NULL OR a.value ILIKE '%' || sqlc.narg(search)::text || '%')
ORDER BY s.taken_at DESC, a.value
LIMIT sqlc.arg(row_limit) OFFSET sqlc.arg(row_offset);

-- name: CountScreenshots :one
SELECT count(*)::int FROM host_screenshots s JOIN assets a ON a.id = s.asset_id
WHERE s.image IS NOT NULL
  AND (sqlc.narg(project_id)::uuid IS NULL OR s.project_id = sqlc.narg(project_id)::uuid)
  AND (sqlc.narg(search)::text IS NULL OR a.value ILIKE '%' || sqlc.narg(search)::text || '%');
