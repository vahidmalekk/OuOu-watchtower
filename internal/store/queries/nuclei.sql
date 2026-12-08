-- name: GetNucleiState :one
SELECT * FROM nuclei_state WHERE id;

-- name: RequestNucleiUpdate :exec
UPDATE nuclei_state SET update_requested_at = now(), update_requested_by = sqlc.narg(user_id) WHERE id;

-- name: SetNucleiUpdating :exec
UPDATE nuclei_state SET state = 'updating', worker_id = sqlc.arg(worker_id) WHERE id;

-- name: SetNucleiState :exec
UPDATE nuclei_state
SET state = 'idle', engine_version = sqlc.arg(engine_version), checked_at = now(), last_error = sqlc.arg(last_error),
    updated_at = CASE WHEN sqlc.arg(ok)::boolean THEN now() ELSE updated_at END,
    changed_at = CASE WHEN sqlc.arg(templates_version)::text <> '' AND sqlc.arg(templates_version)::text <> templates_version THEN now() ELSE changed_at END,
    templates_version = CASE WHEN sqlc.arg(templates_version)::text <> '' THEN sqlc.arg(templates_version)::text ELSE templates_version END,
    worker_id = sqlc.arg(worker_id),
    update_requested_at = CASE WHEN update_requested_at <= sqlc.arg(started_at)::timestamptz THEN NULL ELSE update_requested_at END
WHERE id;

-- name: SetNucleiIndexed :exec
UPDATE nuclei_state SET indexed_version = sqlc.arg(indexed_version), templates_total = sqlc.arg(templates_total) WHERE id;

-- name: DeleteNucleiTemplates :exec
DELETE FROM nuclei_templates;

-- name: InsertNucleiTemplates :copyfrom
INSERT INTO nuclei_templates (path, template_id, name, severity, protocol, category, tags, authors, description, refs, verified)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11);

-- name: ListNucleiTemplates :many
SELECT * FROM nuclei_templates t
WHERE (sqlc.narg(severity)::text IS NULL OR t.severity = sqlc.narg(severity)::text)
  AND (sqlc.narg(protocol)::text IS NULL OR t.protocol = sqlc.narg(protocol)::text)
  AND (sqlc.narg(category)::text IS NULL OR t.category = sqlc.narg(category)::text)
  AND (sqlc.narg(tag)::text IS NULL OR t.tags @> ARRAY[sqlc.narg(tag)::text])
  AND (sqlc.narg(search)::text IS NULL OR t.template_id ILIKE '%' || sqlc.narg(search)::text || '%'
       OR t.name ILIKE '%' || sqlc.narg(search)::text || '%')
ORDER BY CASE t.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END DESC, t.template_id
LIMIT sqlc.arg(row_limit) OFFSET sqlc.arg(row_offset);

-- name: CountNucleiTemplates :one
SELECT count(*)::int FROM nuclei_templates t
WHERE (sqlc.narg(severity)::text IS NULL OR t.severity = sqlc.narg(severity)::text)
  AND (sqlc.narg(protocol)::text IS NULL OR t.protocol = sqlc.narg(protocol)::text)
  AND (sqlc.narg(category)::text IS NULL OR t.category = sqlc.narg(category)::text)
  AND (sqlc.narg(tag)::text IS NULL OR t.tags @> ARRAY[sqlc.narg(tag)::text])
  AND (sqlc.narg(search)::text IS NULL OR t.template_id ILIKE '%' || sqlc.narg(search)::text || '%'
       OR t.name ILIKE '%' || sqlc.narg(search)::text || '%');

-- name: CountPolicyTemplates :one
-- How many catalogued templates a policy selects (what a check would load).
SELECT count(*)::int FROM nuclei_templates t
WHERE t.protocol = 'http'
  AND t.severity = ANY(sqlc.arg(severities)::text[])
  AND (cardinality(sqlc.arg(include_tags)::text[]) = 0 OR t.tags && sqlc.arg(include_tags)::text[])
  AND NOT (t.tags && sqlc.arg(exclude_tags)::text[])
  AND NOT (t.template_id = ANY(sqlc.arg(exclude_ids)::text[]));

-- name: NucleiTemplateFacets :many
SELECT 'severity'::text AS kind, severity AS name, count(*)::int AS n FROM nuclei_templates GROUP BY severity
UNION ALL SELECT 'protocol', protocol, count(*)::int FROM nuclei_templates GROUP BY protocol
UNION ALL SELECT 'category', category, count(*)::int FROM nuclei_templates WHERE category <> '' GROUP BY category
UNION ALL (SELECT 'tag', tag, count(*)::int FROM nuclei_templates, unnest(tags) AS tag GROUP BY tag ORDER BY 3 DESC LIMIT 150);

-- name: SetProjectVulnPolicy :exec
UPDATE projects SET vuln_policy = sqlc.narg(policy), updated_at = now() WHERE id = sqlc.arg(id);
