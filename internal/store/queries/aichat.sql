-- ---------- conversations ----------

-- name: CreateAIConversation :one
INSERT INTO ai_conversations (id, user_id, project_id) VALUES ($1, $2, $3) RETURNING *;

-- name: ListAIConversations :many
-- A user's own conversations, newest first. A conversation about all projects has no project.
SELECT c.id, c.project_id, COALESCE(p.name, '')::text AS project_name, c.title, c.created_at, c.updated_at
FROM ai_conversations c LEFT JOIN projects p ON p.id = c.project_id
WHERE c.user_id = $1
ORDER BY c.updated_at DESC, c.id DESC
LIMIT 100;

-- name: GetAIConversation :one
-- Only the owner can read a conversation.
SELECT c.id, c.user_id, c.project_id, COALESCE(p.name, '')::text AS project_name, c.title, c.created_at, c.updated_at
FROM ai_conversations c LEFT JOIN projects p ON p.id = c.project_id
WHERE c.id = sqlc.arg(id) AND c.user_id = sqlc.arg(user_id);

-- name: GetAIConversationForWorker :one
SELECT * FROM ai_conversations WHERE id = $1;

-- name: CountAIConversations :one
SELECT count(*)::int FROM ai_conversations WHERE user_id = $1;

-- name: DeleteAIConversation :execrows
DELETE FROM ai_conversations WHERE id = sqlc.arg(id) AND user_id = sqlc.arg(user_id);

-- name: TouchAIConversation :exec
-- The first question becomes the title.
UPDATE ai_conversations
SET updated_at = now(), title = CASE WHEN title = '' THEN sqlc.arg(title) ELSE title END
WHERE id = sqlc.arg(id);

-- ---------- messages ----------

-- name: InsertAIMessage :one
INSERT INTO ai_messages (id, conversation_id, role, content, state, provider, model, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING *;

-- name: ListAIMessages :many
SELECT * FROM ai_messages WHERE conversation_id = $1 ORDER BY created_at, id;

-- name: CountAIMessages :one
SELECT count(*)::int FROM ai_messages WHERE conversation_id = $1;

-- name: CountAIWaiting :one
-- Answers of this conversation that are still being written.
SELECT count(*)::int FROM ai_messages WHERE conversation_id = $1 AND state IN ('PENDING', 'RUNNING');

-- name: CountAIQuestionsSince :one
-- How many questions a user asked since a point in time, over all their conversations.
SELECT count(*)::int
FROM ai_messages m JOIN ai_conversations c ON c.id = m.conversation_id
WHERE c.user_id = sqlc.arg(user_id) AND m.role = 'user' AND m.created_at > sqlc.arg(since);

-- name: ClaimAIMessage :one
-- A worker takes one answer to write. An answer whose worker stopped is taken again after its lease.
UPDATE ai_messages
SET state = 'RUNNING', lease_until = now() + interval '240 seconds'
WHERE id = (
    SELECT m.id FROM ai_messages m
    WHERE m.state = 'PENDING' OR (m.state = 'RUNNING' AND m.lease_until < now())
    ORDER BY m.created_at
    FOR UPDATE SKIP LOCKED
    LIMIT 1)
RETURNING *;

-- name: FinishAIMessage :exec
UPDATE ai_messages
SET state = sqlc.arg(state), content = sqlc.arg(content), error = sqlc.arg(error),
    input_tokens = sqlc.narg(input_tokens), output_tokens = sqlc.narg(output_tokens),
    lease_until = NULL, finished_at = now()
WHERE id = sqlc.arg(id) AND state = 'RUNNING';

-- name: ReleaseAIMessage :exec
-- A worker that is shutting down hands an unfinished answer back, so another one writes it at once.
UPDATE ai_messages SET state = 'PENDING', lease_until = NULL WHERE id = $1 AND state = 'RUNNING';

-- ---------- what the assistant is told about a project ----------

-- name: ChatHostCounts :many
SELECT a.type, a.status, count(*)::int AS total
FROM assets a
WHERE a.project_id = $1 AND a.type IN ('root_domain', 'subdomain', 'ip_address') AND a.scope_status = 'in_scope'
GROUP BY a.type, a.status;

-- name: ChatHosts :many
-- In-scope hosts with what the scans know about them. Active hosts first, then those with the most
-- open ports, so that a cut-off list keeps the most informative ones.
SELECT a.value, a.type, a.status, a.verification, a.first_seen_at, a.last_seen_at,
       COALESCE(hp.ips, '{}')::text[] AS ips, COALESCE(hp.cdn_name, '') AS cdn_name,
       hp.http_up, hp.http_status, COALESCE(hp.http_url, '') AS http_url, COALESCE(hp.http_title, '') AS http_title,
       COALESCE(hp.http_server, '') AS http_server, COALESCE(hp.ports, '{}')::int[] AS ports,
       COALESCE(hp.ports_skipped, '') AS ports_skipped, COALESCE(hp.tech, '{}')::text[] AS tech,
       COALESCE(hp.port_services, '[]'::jsonb) AS port_services
FROM assets a LEFT JOIN host_profiles hp ON hp.asset_id = a.id
WHERE a.project_id = sqlc.arg(project_id) AND a.type IN ('root_domain', 'subdomain', 'ip_address') AND a.scope_status = 'in_scope'
ORDER BY (a.status = 'active') DESC, cardinality(COALESCE(hp.ports, '{}')) DESC, a.value
LIMIT sqlc.arg(max_rows);

-- name: ChatVulnCounts :many
SELECT v.severity, v.status, v.triage, count(*)::int AS total
FROM vulnerabilities v WHERE v.project_id = $1
GROUP BY v.severity, v.status, v.triage;

-- name: ChatVulns :many
-- Open findings, most severe first.
SELECT v.severity, v.name, v.template_id, v.matched_at, v.triage, v.first_seen_at, v.last_seen_at,
       a.value AS host, left(v.description, 300)::text AS description
FROM vulnerabilities v JOIN assets a ON a.id = v.asset_id
WHERE v.project_id = sqlc.arg(project_id) AND v.status = 'open'
ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
         v.last_seen_at DESC, v.id
LIMIT sqlc.arg(max_rows);

-- name: ChatEvents :many
-- Recent changes. What a project's first scan found is its starting point, not a change.
SELECT e.type, e.severity, e.summary, e.occurred_at
FROM events e
WHERE e.project_id = sqlc.arg(project_id) AND e.baseline = false
ORDER BY e.occurred_at DESC, e.id DESC
LIMIT sqlc.arg(max_rows);

-- name: ChatScans :many
SELECT s.state, s.trigger, s.is_baseline, s.created_at, s.started_at, s.finished_at, s.error,
       COALESCE((SELECT string_agg(t.tool_id || ' ' || lower(t.state), ', ' ORDER BY t.seq)
                 FROM tool_executions t
                 WHERE t.scan_id = s.id AND t.state IN ('FAILED', 'TIMED_OUT')), '')::text AS failed_steps
FROM scans s
WHERE s.project_id = sqlc.arg(project_id)
ORDER BY s.created_at DESC
LIMIT sqlc.arg(max_rows);

-- ---------- what the assistant is told in a conversation about all projects ----------

-- name: ChatProjects :many
-- One row per project with its totals. Archived projects last.
SELECT p.id, p.name, p.status, p.max_intrusiveness, p.last_scan_at,
       (SELECT count(*) FROM assets a WHERE a.project_id = p.id AND a.type IN ('root_domain', 'subdomain', 'ip_address')
          AND a.scope_status = 'in_scope' AND a.status = 'active')::int AS hosts_active,
       (SELECT count(*) FROM assets a WHERE a.project_id = p.id AND a.type IN ('root_domain', 'subdomain', 'ip_address')
          AND a.scope_status = 'in_scope' AND a.status <> 'active')::int AS hosts_inactive,
       (SELECT count(*) FROM vulnerabilities v WHERE v.project_id = p.id AND v.status = 'open' AND v.severity = 'critical')::int AS open_critical,
       (SELECT count(*) FROM vulnerabilities v WHERE v.project_id = p.id AND v.status = 'open' AND v.severity = 'high')::int AS open_high,
       (SELECT count(*) FROM vulnerabilities v WHERE v.project_id = p.id AND v.status = 'open' AND v.severity = 'medium')::int AS open_medium,
       (SELECT count(*) FROM vulnerabilities v WHERE v.project_id = p.id AND v.status = 'open'
          AND v.severity NOT IN ('critical', 'high', 'medium'))::int AS open_low,
       COALESCE((SELECT s.state FROM scans s WHERE s.project_id = p.id ORDER BY s.created_at DESC LIMIT 1), '')::text AS last_scan_state
FROM projects p
ORDER BY (p.status = 'archived'), lower(p.name), p.id
LIMIT 300;

-- name: ChatVulnsAll :many
-- Open findings of every project, most severe first.
SELECT p.name AS project_name, v.severity, v.name, v.template_id, v.matched_at, v.triage, v.first_seen_at, v.last_seen_at,
       a.value AS host
FROM vulnerabilities v JOIN assets a ON a.id = v.asset_id JOIN projects p ON p.id = v.project_id
WHERE v.status = 'open'
ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
         v.last_seen_at DESC, v.id
LIMIT $1;

-- name: ChatEventsAll :many
-- Recent changes of every project. What a project's first scan found is its starting point, not a change.
SELECT p.name AS project_name, e.type, e.severity, e.summary, e.occurred_at
FROM events e JOIN projects p ON p.id = e.project_id
WHERE e.baseline = false
ORDER BY e.occurred_at DESC, e.id DESC
LIMIT $1;
