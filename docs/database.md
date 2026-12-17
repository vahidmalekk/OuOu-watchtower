# Database

PostgreSQL is the system of record, the scan queue and the notification outbox. This document
describes the schema as the migrations in `migrations/` create it (version 22). It replaces the
design proposal that used to be here, which described tables that were never built.

- Migrations are numbered SQL files, applied in order by `watchtower migrate` under an advisory lock,
  and only ever go forward: the program has no path down, and it refuses to become ready on a schema
  version other than the one it was built for.
- Queries are hand-written in `internal/store/queries/*.sql` and compiled to Go by sqlc into
  `internal/store/db` (`scripts/dev.sh sqlc`). The one exception is `internal/scansnap`, which
  copies whole rows as JSON and is written by hand (see below).
- Two roles: migrations run as `watchtower_owner`; the API and the workers connect as
  `watchtower_app`, which cannot change the schema and cannot update or delete `audit_logs`.
  Grants are re-applied at the end of every migration run.

The tables below are the schema as of migration 0019: 38 application tables plus `goose_db_version`. Migrations 0020 to 0022 are described in their own section at the end. Conventions that hold everywhere: `uuid` keys are UUIDv7 generated in Go (no database default), every timestamp is `timestamptz`, enumerations are `text` + `CHECK`, `jsonb` columns are `NOT NULL` with a default. "NN" = `NOT NULL`. Unless a rule is given, a foreign key has no `ON DELETE` clause (`NO ACTION`). Constraint names are PostgreSQL's defaults unless a name is shown.

## Identity and access (0001)

| Table | Columns | Constraints | Indexes |
|---|---|---|---|
| `roles` | `name` text PK, `description` NN, `rank` int NN | `rank` UNIQUE | — (seed: viewer 10, operator 20, admin 30; app role cannot write) |
| `users` | `id` PK, `email` NN, `display_name` NN, `password_hash` NN, `role` NN → `roles(name)`, `status` NN default `active`, `failed_logins` int NN 0, `locked_until`, `last_login_at`, `password_changed_at` NN now(), `created_at`, `updated_at` | `status` ∈ active, disabled | `users_email_key` UNIQUE (`lower(email)`) |
| `identities` | `id` PK, `user_id` NN → users CASCADE, `issuer` NN, `subject` NN, `created_at` | UNIQUE (`issuer`, `subject`) | — (unused; reserved for OIDC) |
| `sessions` | `id` PK, `user_id` NN → users CASCADE, `token_hash` bytea NN, `csrf_token` NN, `created_at`, `last_seen_at`, `idle_expires_at` NN, `absolute_expires_at` NN, `ip` NN '', `user_agent` NN '', `revoked_at` | `token_hash` UNIQUE | `sessions_user_id_idx` (`user_id`), `sessions_absolute_expires_at_idx` (`absolute_expires_at`) |
| `api_tokens` | `id` PK, `user_id` NN → users CASCADE, `name` NN, `prefix` NN, `token_hash` bytea NN, `created_at`, `expires_at`, `last_used_at`, `revoked_at` | `token_hash` UNIQUE | `api_tokens_user_id_idx` (`user_id`) |
| `audit_logs` | `id` PK, `at` NN now(), `actor_user_id` → users, `actor_type` NN, `actor_label` NN '', `action` NN, `object_type` NN '', `object_id` text NN '', `outcome` NN, `ip` NN '', `correlation_id` NN '', `details` jsonb NN '{}' | `actor_type` ∈ user, token, system, anonymous; `outcome` ∈ success, failure, denied | `audit_logs_action_idx` (`action`, `id` DESC). App role has INSERT + SELECT only (`internal/migrate`). |

## Projects, scope, tools, workers (0002, 0003, 0006, 0013)

| Table | Columns | Constraints | Indexes |
|---|---|---|---|
| `projects` | `id` PK, `name` NN, `slug` NN, `description` NN '', `tags` text[] NN '{}', `timezone` NN 'UTC', `status` NN 'active', `max_intrusiveness` int NN 1, `scan_interval_seconds` int (NULL = manual only), `next_scan_at`, `last_scan_at`, `inactive_after_misses` int NN 3, `notify_baseline` bool NN false, `baseline_done` bool NN false, `created_by` → users, `created_at`, `updated_at`, `vuln_policy` jsonb NULL (0006; NULL = global policy) | `slug` UNIQUE; `status` ∈ active, paused, archived; `max_intrusiveness` 0–3; `scan_interval_seconds` NULL or ≥ 300; `inactive_after_misses` 1–20 | `projects_due_idx` (`next_scan_at`) WHERE `status = 'active' AND scan_interval_seconds IS NOT NULL` |
| `targets` | `id` PK, `project_id` NN → projects CASCADE, `type` NN, `value` NN, `include_subdomains` bool NN true, `created_at` | `type` ∈ root_domain, subdomain, ip_address, cidr; UNIQUE (`project_id`, `type`, `value`) | — |
| `scope_exclusions` | `id` PK, `project_id` NN → projects CASCADE, `kind` NN, `value` NN, `created_at` | `kind` ∈ domain, ip, cidr, pattern (0003); UNIQUE (`project_id`, `kind`, `value`) | — |
| `tools` | `id` text PK, `enabled` bool NN true, `config` jsonb NN '{}', `updated_at` | — | — (rows created by `EnsureTool`; descriptors live in code) |
| `project_tools` | `project_id` → projects CASCADE, `tool_id` → tools, `enabled` bool NN | PK (`project_id`, `tool_id`) | — |
| `workers` | `id` text PK, `hostname` NN, `version` NN, `started_at`, `last_heartbeat_at`, `slots_total` int NN, `slots_used` int NN 0, `cpus` float8 NN 0, `memory_bytes` bigint NN 0 | — | — (rows older than 1 h are deleted by the scheduler) |
| `tool_status` | `worker_id` → workers CASCADE, `tool_id` text, `installed` bool NN, `version` NN '', `error` NN '', `details` jsonb NN '{}', `checked_at` | PK (`worker_id`, `tool_id`) | — |
| `credentials` | `id` PK, `provider` NN, `secret` bytea NN (envelope-encrypted), `key_count` int NN, `hint` NN '', `updated_by` → users, `created_at`, `updated_at` | `provider` UNIQUE | — |
| `worker_settings` (0013) | `id` bool PK default true, `max_concurrent_scans`, `cluster_max_running_scans`, `max_tools_per_scan`, `max_hosts_per_scan`, `tool_timeout_minutes`, `scan_timeout_minutes` (all int NULL = deployment value), `updated_at`, `updated_by` → users SET NULL | `CHECK (id)` (singleton); ranges 0–16, 1–64, 1–8, 100–200000, 1–240, 5–1440 | — |

## Scans (0002)

| Table | Columns | Constraints | Indexes |
|---|---|---|---|
| `scans` | `id` PK, `project_id` NN → projects CASCADE, `trigger` NN, `state` NN, `is_baseline` bool NN false, `requested_by` → users, `priority` int NN 0, `attempt` int NN 0, `max_attempts` int NN 2, `timeout_seconds` int NN 1800, `cancel_requested` bool NN false, `worker_id` text (no FK), `lease_expires_at`, `current_step` NN '', `error` NN '', `stats` jsonb NN '{}', `created_at` NN now(), `started_at`, `finished_at` | `trigger` ∈ manual, schedule; `state` ∈ QUEUED, RUNNING, COMPLETED, PARTIALLY_COMPLETED, FAILED, CANCELLED, TIMED_OUT | `scans_one_active_per_project` UNIQUE (`project_id`) WHERE `state IN ('QUEUED','RUNNING')`; `scans_queue_idx` (`priority` DESC, `created_at`) WHERE `state = 'QUEUED'`; `scans_lease_idx` (`lease_expires_at`) WHERE `state = 'RUNNING'`; `scans_project_idx` (`project_id`, `id` DESC) |
| `tool_executions` | `id` PK, `scan_id` NN → scans CASCADE, `seq` int NN, `module_id` NN, `tool_id` NN (no FK), `input` NN '', `tool_version` NN '', `state` NN 'PENDING', `detail` NN '', `started_at`, `finished_at`, `exit_code` int, `findings` int NN 0, `rejected` int NN 0, `error` NN '', `stderr_tail` NN '' | `state` ∈ PENDING, RUNNING, COMPLETED, FAILED, TIMED_OUT, SKIPPED, CANCELLED. (`scan_id`, `seq`) is **not** unique. | `tool_executions_scan_idx` (`scan_id`, `seq`), `tool_executions_tool_idx` (`tool_id`, `id` DESC) |

## Inventory (0002, 0004, 0005, 0006, 0010, 0011, 0014)

| Table | Columns | Constraints | Indexes |
|---|---|---|---|
| `assets` | `id` PK, `project_id` NN → projects CASCADE, `type` NN, `value` NN, `root_domain` NN '', `status` NN 'active', `verification` NN 'unverified', `scope_status` NN, `first_seen_at` NN now(), `last_seen_at` NN now(), `last_verified_at`, `missed_checks` int NN 0, `generation` int NN 0, `first_scan_id` uuid (**no FK**), `attributes` jsonb NN '{}' | `type` ∈ root_domain, subdomain, ip_address, dns_record; `status` ∈ active, inactive; `verification` ∈ unverified, verified; `scope_status` ∈ in_scope, out_of_scope, excluded; UNIQUE (`project_id`, `type`, `value`) | `assets_project_type_idx` (`project_id`, `type`, `status`), `assets_first_seen_idx` (`project_id`, `first_seen_at` DESC), `assets_value_idx` (`value` text_pattern_ops) |
| `asset_sources` | `asset_id` → assets CASCADE, `tool_id` text, `provider` NN '', `first_seen_at`, `last_seen_at`, `observation_count` int NN 1 | PK (`asset_id`, `tool_id`, `provider`) | — |
| `asset_relationships` | `from_asset_id` → assets CASCADE, `to_asset_id` → assets CASCADE, `type` text (no CHECK; written: subdomain_of, has_record, resolves_to, cname_to, ptr_to), `first_seen_at`, `last_seen_at` | PK (`from_asset_id`, `to_asset_id`, `type`) | `asset_relationships_to_idx` (`to_asset_id`) |
| `observations` | `id` PK, `project_id` NN → projects CASCADE, `scan_id` NN → scans CASCADE, `tool_execution_id` uuid (**no FK**), `asset_id` NN → assets CASCADE, `tool_id` NN, `provider` NN '', `observed_at` NN now(), `attributes` jsonb NN '{}' | — (not partitioned) | `observations_asset_idx` (`asset_id`, `id` DESC), `observations_scan_idx` (`scan_id`) |
| `host_profiles` (0004) | `asset_id` PK → assets CASCADE, `project_id` NN → projects CASCADE, `ips` text[] NN '{}', `cdn_checked` bool NN false, `cdn_name` NN '', `http_checked_at`, `http_up` bool NULL, `http_status` int NULL, `http_url` NN '', `http_title` NN '', `http_server` NN '', `http_endpoints` jsonb NN '[]', `ports_checked_at`, `ports_skipped` NN '', `ports` int[] NN '{}', `tech` text[] NN '{}', `services` text[] NN '{}', `updated_at` NN now(), `vuln_checked_at`, `vuln_scan_id` uuid (**no FK**) (0005), `vuln_status` NN '' (values '', checked, incomplete, skipped; no CHECK), `vuln_detail` NN '', `vuln_templates_version` NN '' (0006), `port_services` jsonb NN '[]', `services_checked_at` (0014) | — | `host_profiles_project_idx` (`project_id`), `host_profiles_services_idx` GIN (`services`), `host_profiles_ports_idx` GIN (`ports`) |
| `host_screenshots` (0010) | `asset_id` PK → assets CASCADE, `project_id` NN → projects CASCADE, `url` NN '', `image` bytea NULL (JPEG), `bytes` int NN 0, `taken_at`, `scan_id` → scans SET NULL, `tried_at` NN now(), `error` NN '' | — | `host_screenshots_project_idx` (`project_id`, `taken_at` DESC) |
| `host_vhosts` (0011) | `id` PK, `project_id` NN → projects CASCADE, `asset_id` NN → assets CASCADE, `ip` text NN, `port` int NN, `scheme` NN, `kind` NN, `status` int NN, `title` NN '', `bytes` int NN 0, `first_seen_at`, `last_seen_at`, `scan_id` → scans SET NULL | `port` 1–65535; `scheme` ∈ http, https; `kind` ∈ hidden, origin; UNIQUE (`asset_id`, `ip`, `port`) | `host_vhosts_project_idx` (`project_id`, `ip`, `port`) |

## Vulnerabilities (0005, 0006)

| Table | Columns | Constraints | Indexes |
|---|---|---|---|
| `vulnerabilities` | `id` PK, `project_id` NN → projects CASCADE, `asset_id` NN → assets CASCADE, `template_id` NN, `matcher` NN '', `matched_at` NN (latest evidence), `name` NN, `severity` NN, `description` NN '', `tags`/`refs`/`extracted` text[] NN '{}', `status` NN 'open', `generation` int NN 1, `misses` int NN 0, `first_scan_id` → scans SET NULL, `last_scan_id` → scans SET NULL, `first_seen_at`, `last_seen_at`, `resolved_at`, `templates_version` NN '', `engine_version` NN '', `triage` NN 'none', `triage_note` NN '', `triage_by` → users SET NULL, `triage_at`, `endpoint` NN '' | `severity` ∈ info, low, medium, high, critical; `status` ∈ open, resolved; `triage` ∈ none, accepted_risk, false_positive; `vulnerabilities_identity_key` UNIQUE (`asset_id`, `template_id`, `matcher`, `endpoint`) | `vulnerabilities_project_idx` (`project_id`, `status`), `vulnerabilities_scan_idx` (`last_scan_id`) |
| `vulnerability_sightings` | `vulnerability_id` → vulnerabilities CASCADE, `scan_id` → scans CASCADE, `seen_at` NN now(), `templates_version` NN '' | PK (`vulnerability_id`, `scan_id`) | `vulnerability_sightings_scan_idx` (`scan_id`) |
| `nuclei_templates` | `path` text PK, `template_id` NN, `name` NN '', `severity` NN 'unknown' (no CHECK), `protocol` NN '', `category` NN '', `tags`/`authors`/`refs` text[] NN '{}', `description` NN '', `verified` bool NN false | — (replaced wholesale: DELETE + COPY in one transaction) | `nuclei_templates_id_idx` (`template_id`), `nuclei_templates_tags_idx` GIN (`tags`), `nuclei_templates_sev_idx` (`severity`, `protocol`) |
| `nuclei_state` | `id` bool PK default true, `engine_version`, `templates_version`, `indexed_version` (NN ''), `templates_total` int NN 0, `updated_at`, `changed_at`, `checked_at`, `last_error` NN '', `state` NN 'idle', `worker_id` NN '', `update_requested_at`, `update_requested_by` → users SET NULL | `CHECK (id)` (singleton); `state` ∈ idle, updating | — |

## Events and notifications (0002, 0005, 0007, 0009, 0012)

| Table | Columns | Constraints | Indexes |
|---|---|---|---|
| `events` | `id` PK, `project_id` NN → projects CASCADE, `type` text NN (no CHECK), `severity` NN, `asset_id` → assets CASCADE, `scan_id` → scans CASCADE, `occurred_at` NN now(), `summary` NN, `previous`/`current`/`source` jsonb NN '{}', `baseline` bool NN false, `dedup_key` NN (sha-256 hex) | `severity` ∈ info, low, medium, high, critical; UNIQUE (`project_id`, `dedup_key`) | `events_project_idx` (`project_id`, `id` DESC), `events_asset_idx` (`asset_id`, `id` DESC), `events_scan_idx` (`scan_id`) |
| `alert_closures` (0012) | `event_id` PK → events CASCADE, `closed_by` → users SET NULL, `closed_at` NN now(), `reason` NN | `length(reason)` 3–500 | `alert_closures_closed_at_idx` (`closed_at` DESC) |
| `notification_channels` | `id` PK, `project_id` → projects CASCADE (NULL = all projects), `kind` NN, `name` NN, `enabled` bool NN true, `config` jsonb NN '{}', `secret` bytea NN (encrypted), `hint` NN '', `event_types` text[] NN '{}', `min_severity` NN 'low', `created_by` → users, `created_at`, `updated_at`, `vuln_min_severity` NN 'medium' (0005), `tg_update_offset` bigint NN 0, `tg_bot_username` NN '', `tg_polled_at`, `tg_next_poll_at` NN now(), `tg_poll_error` NN '', `tg_poll_lease` (0007) | `kind` ∈ mattermost, telegram, webhook; `min_severity` ∈ the five severities; `vuln_min_severity` ∈ off + the five | — |
| `notification_deliveries` | `id` PK, `channel_id` NN → channels CASCADE, `project_id` → projects CASCADE, `scan_id` → scans CASCADE, `kind` NN, `state` NN 'PENDING', `event_count` int NN 0, `body` NN, `attempt` int NN 0, `max_attempts` int NN 5, `next_attempt_at` NN now(), `lease_until`, `last_error` NN '', `response_code` int, `created_at` NN now(), `delivered_at`, `asset_id` → assets SET NULL, `format` NN '' (0009) | `kind` ∈ scan, test, asset; `state` ∈ PENDING, SENDING, DELIVERED, FAILED, DEAD; `format` ∈ '', html | `notification_deliveries_scan_key` UNIQUE (`channel_id`, `scan_id`) WHERE `kind = 'scan'`; `notification_deliveries_asset_key` UNIQUE (`channel_id`, `scan_id`, `asset_id`) WHERE `kind = 'asset'`; `notification_deliveries_asset_idx` (`asset_id`, `channel_id`) WHERE `kind = 'asset'`; `notification_deliveries_due_idx` (`next_attempt_at`) WHERE `state IN ('PENDING','FAILED')`; `notification_deliveries_recent_idx` (`id` DESC) |
| `notification_delivery_recipients` (0007) | `delivery_id` → deliveries CASCADE, `chat_id` text, `label` NN '', `state` NN, `response_code` int, `error` NN '', `attempted_at` NN now() | PK (`delivery_id`, `chat_id`); `state` ∈ DELIVERED, FAILED | — |
| `telegram_subscribers` (0007) | `channel_id` → channels CASCADE, `chat_id` bigint, `chat_type` NN, `username` NN '', `display_name` NN '', `status` NN, `first_seen_at`, `last_seen_at`, `decided_by` → users SET NULL, `decided_at`, `last_delivered_at`, `last_error` NN '' | PK (`channel_id`, `chat_id`); `chat_type` ∈ private, group, supergroup, channel; `status` ∈ pending, active, removed, stopped | — |

## AI (0015–0019)

| Table | Columns | Constraints | Indexes |
|---|---|---|---|
| `ai_providers` | `provider` text PK, `enabled` bool NN false, `is_default` bool NN false, `base_url` NN '', `model` NN '', `secret` bytea NULL, `hint` NN '', `check_state` NN 'NONE', `check_requested_at`, `check_lease_until`, `checked_at`, `check_detail` NN '', `models` jsonb NN '[]', `updated_by` → users SET NULL, `updated_at` | `provider` ∈ claude, openrouter, ollama, venice, deepseek (0018); `CHECK (NOT is_default OR enabled)`; `check_state` ∈ NONE, PENDING, RUNNING, OK, FAILED | `ai_providers_one_default` UNIQUE (`is_default`) WHERE `is_default` (five seeded rows) |
| `ai_conversations` | `id` PK, `user_id` NN → users CASCADE, `project_id` → projects CASCADE, **nullable since 0019** (NULL = all projects), `title` NN '', `created_at`, `updated_at` | — | `ai_conversations_user_idx` (`user_id`, `updated_at` DESC) |
| `ai_messages` | `id` PK, `conversation_id` NN → conversations CASCADE, `role` NN, `content` NN '', `state` NN 'DONE', `error` NN '', `provider` NN '', `model` NN '', `input_tokens`, `output_tokens`, `lease_until`, `created_at` NN now(), `finished_at` | `role` ∈ user, assistant; `state` ∈ PENDING, RUNNING, DONE, FAILED | `ai_messages_conversation_idx` (`conversation_id`, `created_at`, `id`); `ai_messages_waiting_idx` (`created_at`) WHERE `state IN ('PENDING','RUNNING')` |
| `ai_reviews` | `id` PK, `kind` NN, `project_id` NN → projects CASCADE, `vulnerability_id` → vulnerabilities CASCADE, `asset_id` → assets CASCADE, `state` NN 'PENDING', `verdict` NN '' (no CHECK), `content` NN '', `error` NN '', `provider` NN '', `model` NN '', `input_tokens`, `output_tokens`, `requested_by` → users SET NULL, `requested_at` NN now(), `lease_until`, `finished_at` | `kind` ∈ finding, services; `state` ∈ PENDING, RUNNING, DONE, FAILED; CHECK: finding ⇒ `vulnerability_id` set and `asset_id` NULL, services ⇒ the reverse | `ai_reviews_finding_key` UNIQUE (`vulnerability_id`) WHERE `kind = 'finding'`; `ai_reviews_services_key` UNIQUE (`asset_id`) WHERE `kind = 'services'`; `ai_reviews_waiting_idx` (`requested_at`) WHERE `state IN ('PENDING','RUNNING')`; `ai_reviews_requester_idx` (`requested_by`, `requested_at`) |

## Things to know about the schema

- Scans are the queue unit. There is no `jobs`, `schedules`, `modules` or `raw_outputs` table; a project's schedule is `scan_interval_seconds` + `next_scan_at` on `projects`.
- Nothing is ever deleted from `assets`, `events`, `observations`, `scans`, `tool_executions`, `vulnerabilities` or `notification_deliveries` except by deleting the whole project. Users cannot be deleted (no query exists); they are disabled.
- Three `uuid` columns reference another table without a foreign key: `assets.first_scan_id`, `observations.tool_execution_id`, `host_profiles.vuln_scan_id`.
- `events` is also the de-duplication ledger: `InsertEvent` relies on UNIQUE (`project_id`, `dedup_key`) to make repeated reports harmless (a retention job must not delete the rows that keep an open finding from being announced again).
- `host_profiles.services` is derived data written by three scan steps (`SetHostPorts`, `SetHostHTTP`, `SetHostPortServices`), each replacing the whole array.

## Migrations 0020 to 0022

| Migration | Change | Why |
|---|---|---|
| `0020_scan_snapshots` | Table `scan_snapshots` (`scan_id` → scans CASCADE, `kind` ∈ asset, profile, vulnerability, vhost, added_target, `row_id` uuid, `data` jsonb; PK (`scan_id`, `kind`, `row_id`); **UNLOGGED**). Columns `scans.snapshot_at`, `scans.snapshot_rows`. | The state a scan compares its results with, saved when the scan first starts and put back before the scan runs again after an interruption, or when the scheduler gives it up. Removed when the scan ends. Unlogged because it is written on every scan and needed only if that scan is interrupted; `snapshot_rows` lets a copy lost in a database crash be noticed. See `internal/scansnap`. |
| `0021_delivery_retry_horizon` | Default of `notification_deliveries.max_attempts` 5 → 12. | Twelve attempts with the existing back-off cover about three hours; five covered seven and a half minutes. Test messages are still tried once. |
| `0022_unreachable_confirmation` | Columns `host_profiles.port_misses` jsonb (port → scans in a row that missed it) and `host_profiles.http_misses` int. | A port is reported closed, and a site as no longer answering, only after the project's `inactive_after_misses` completed scans in a row. |

## Growth and indexes

Nothing is deleted from the history tables except with a project (see above), and there is no
retention job yet. `observations` grows by one row per resolved host and scan and is the first table
to become large; `events`, `tool_executions` and `notification_deliveries` follow. `events` is also
the ledger that keeps a change from being announced twice, which a retention job must respect.

`docs/PERFORMANCE_REPORT.md` holds the measurements and lists the indexes and query changes that a
review of the queries recommends for large inventories.
