-- name: UpsertVulnerability :one
INSERT INTO vulnerabilities (id, project_id, asset_id, template_id, matcher, matched_at, name, severity, description, tags, refs, extracted,
                             first_scan_id, last_scan_id, templates_version, engine_version, endpoint)
VALUES (sqlc.arg(id), sqlc.arg(project_id), sqlc.arg(asset_id), sqlc.arg(template_id), sqlc.arg(matcher), sqlc.arg(matched_at), sqlc.arg(name),
        sqlc.arg(severity), sqlc.arg(description), sqlc.arg(tags), sqlc.arg(refs), sqlc.arg(extracted), sqlc.narg(scan_id), sqlc.narg(scan_id),
        sqlc.arg(templates_version), sqlc.arg(engine_version), sqlc.arg(endpoint))
ON CONFLICT (asset_id, template_id, matcher, endpoint) DO UPDATE
SET matched_at = EXCLUDED.matched_at, name = EXCLUDED.name, severity = EXCLUDED.severity, description = EXCLUDED.description, tags = EXCLUDED.tags, refs = EXCLUDED.refs,
    extracted = EXCLUDED.extracted, last_scan_id = EXCLUDED.last_scan_id, last_seen_at = now(), misses = 0,
    templates_version = EXCLUDED.templates_version, engine_version = EXCLUDED.engine_version,
    generation = vulnerabilities.generation + CASE WHEN vulnerabilities.status = 'resolved' THEN 1 ELSE 0 END,
    status = 'open', resolved_at = NULL
RETURNING id, generation, triage;

-- name: InsertVulnerabilitySighting :exec
INSERT INTO vulnerability_sightings (vulnerability_id, scan_id, templates_version) VALUES ($1, $2, $3)
ON CONFLICT (vulnerability_id, scan_id) DO NOTHING;

-- name: ListVulnerabilitySightings :many
SELECT vs.scan_id, vs.seen_at, vs.templates_version
FROM vulnerability_sightings vs WHERE vs.vulnerability_id = $1 ORDER BY vs.seen_at DESC LIMIT 50;

-- name: GetVulnerability :one
SELECT v.*, a.value AS host, p.name AS project_name
FROM vulnerabilities v JOIN assets a ON a.id = v.asset_id JOIN projects p ON p.id = v.project_id
WHERE v.id = $1;

-- name: SetVulnerabilityTriage :execrows
UPDATE vulnerabilities
SET triage = sqlc.arg(triage), triage_note = sqlc.arg(note), triage_by = sqlc.narg(triage_by), triage_at = now()
WHERE id = sqlc.arg(id);

-- name: MissVulnerabilities :many
-- Open findings on the hosts that were just checked, which this scan did not report again. Only
-- findings the check could have found count: at an address it was given (endpoints; NULL: any), of
-- a severity it looked for (severities; NULL: any), from a template it ran (not excluded_ids).
UPDATE vulnerabilities SET misses = misses + 1
WHERE project_id = sqlc.arg(project_id) AND status = 'open' AND asset_id = ANY(sqlc.arg(asset_ids)::uuid[])
  AND last_scan_id IS DISTINCT FROM sqlc.arg(scan_id)::uuid
  -- Each checker only speaks for its own findings: the service scan's are named "nmap/…".
  AND (template_id LIKE 'nmap/%') = sqlc.arg(from_service_scan)::bool
  AND (sqlc.narg(endpoints)::text[] IS NULL OR endpoint = ANY(sqlc.narg(endpoints)::text[]))
  AND (sqlc.narg(severities)::text[] IS NULL OR severity = ANY(sqlc.narg(severities)::text[]))
  AND NOT (template_id = ANY(COALESCE(sqlc.narg(excluded_ids)::text[], '{}')))
RETURNING id, asset_id, template_id, name, severity, matched_at, misses, generation;

-- name: ResolveVulnerability :exec
UPDATE vulnerabilities SET status = 'resolved', resolved_at = now() WHERE id = $1;

-- name: ListVulnerabilities :many
SELECT v.*, a.value AS host, p.name AS project_name
FROM vulnerabilities v JOIN assets a ON a.id = v.asset_id JOIN projects p ON p.id = v.project_id
WHERE (sqlc.narg(project_id)::uuid IS NULL OR v.project_id = sqlc.narg(project_id)::uuid)
  AND (sqlc.narg(asset_id)::uuid IS NULL OR v.asset_id = sqlc.narg(asset_id)::uuid)
  AND (sqlc.narg(status)::text IS NULL OR v.status = sqlc.narg(status)::text)
  AND (sqlc.narg(severity)::text IS NULL OR v.severity = sqlc.narg(severity)::text)
  AND (sqlc.narg(triage)::text IS NULL OR v.triage = sqlc.narg(triage)::text)
  AND (sqlc.narg(search)::text IS NULL OR v.name ILIKE '%' || sqlc.narg(search)::text || '%'
       OR v.template_id ILIKE '%' || sqlc.narg(search)::text || '%' OR a.value ILIKE '%' || sqlc.narg(search)::text || '%')
ORDER BY CASE v.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC,
         v.last_seen_at DESC, v.id
LIMIT sqlc.arg(row_limit);

-- name: VulnerabilityCounts :many
SELECT severity, count(*)::int AS open
FROM vulnerabilities
WHERE status = 'open' AND triage = 'none' AND (sqlc.narg(project_id)::uuid IS NULL OR project_id = sqlc.narg(project_id)::uuid)
GROUP BY severity;

-- name: VulnerabilityStatusCounts :one
SELECT count(*) FILTER (WHERE status = 'open' AND triage = 'none')::int AS open,
       count(*) FILTER (WHERE status = 'open' AND triage = 'accepted_risk')::int AS accepted_risk,
       count(*) FILTER (WHERE status = 'open' AND triage = 'false_positive')::int AS false_positive,
       count(*) FILTER (WHERE status = 'resolved')::int AS resolved
FROM vulnerabilities WHERE project_id = $1;

-- name: ListScanVulnerabilities :many
-- What a scan reported, for the notification digest.
SELECT v.id, v.asset_id, v.template_id, v.name, v.severity, v.matched_at
FROM vulnerabilities v
WHERE v.last_scan_id = sqlc.arg(scan_id)::uuid AND v.status = 'open'
ORDER BY CASE v.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, v.name, v.id;

-- name: ListVulnCheckedHosts :many
SELECT asset_id FROM host_profiles WHERE vuln_scan_id = sqlc.arg(scan_id)::uuid AND vuln_status = 'checked';

-- name: SetHostsVulnStatus :exec
UPDATE host_profiles
SET vuln_status = sqlc.arg(status), vuln_detail = sqlc.arg(detail), vuln_scan_id = sqlc.arg(scan_id)::uuid,
    vuln_templates_version = sqlc.arg(templates_version),
    vuln_checked_at = CASE WHEN sqlc.arg(status)::text = 'checked' THEN now() ELSE vuln_checked_at END
WHERE asset_id = ANY(sqlc.arg(asset_ids)::uuid[]);

-- name: ListThirdPartyAliases :many
-- Hostnames that are an alias (CNAME) of a name outside the project's scope.
SELECT r.from_asset_id AS asset_id, min(t.value)::text AS target
FROM asset_relationships r JOIN assets t ON t.id = r.to_asset_id JOIN assets f ON f.id = r.from_asset_id
WHERE f.project_id = $1 AND r.type = 'cname_to' AND t.scope_status <> 'in_scope' AND t.status = 'active'
GROUP BY r.from_asset_id;

-- name: ListProjectHostAssessments :many
-- Every active in-scope hostname of a project with what the vulnerability assessment did with it.
SELECT a.id, a.value, a.verification, COALESCE(hp.http_up, false)::boolean AS http_up, COALESCE(hp.vuln_status, '')::text AS vuln_status,
       COALESCE(hp.vuln_detail, '')::text AS vuln_detail, hp.vuln_checked_at, COALESCE(hp.vuln_templates_version, '')::text AS vuln_templates_version,
       COALESCE(hp.cdn_name, '')::text AS cdn_name
FROM assets a LEFT JOIN host_profiles hp ON hp.asset_id = a.id
WHERE a.project_id = $1 AND a.scope_status = 'in_scope' AND a.status = 'active'
  AND (a.type IN ('root_domain', 'subdomain') OR (a.type = 'ip_address' AND hp.asset_id IS NOT NULL))
ORDER BY a.value;

-- name: LastVulnScan :one
-- The most recent scan of a project that ran the vulnerability check.
SELECT s.id, s.state, s.finished_at, te.state AS check_state, te.started_at AS check_started_at, te.finished_at AS check_finished_at,
       te.tool_version, te.detail
FROM tool_executions te JOIN scans s ON s.id = te.scan_id
WHERE s.project_id = $1 AND te.tool_id = 'nuclei' AND te.input = 'check for vulnerabilities' AND te.state NOT IN ('PENDING', 'SKIPPED')
ORDER BY te.id DESC LIMIT 1;
