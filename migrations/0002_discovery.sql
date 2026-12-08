-- +goose Up

-- ---------- projects and scope ----------
CREATE TABLE projects (
    id                    uuid PRIMARY KEY,
    name                  text NOT NULL,
    slug                  text NOT NULL UNIQUE,
    description           text NOT NULL DEFAULT '',
    tags                  text[] NOT NULL DEFAULT '{}',
    timezone              text NOT NULL DEFAULT 'UTC',
    status                text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'archived')),
    -- 0 = passive only (third-party data), 1 = DNS resolution allowed. Higher levels are reserved.
    max_intrusiveness     integer NOT NULL DEFAULT 1 CHECK (max_intrusiveness BETWEEN 0 AND 3),
    -- NULL = manual scans only.
    scan_interval_seconds integer CHECK (scan_interval_seconds IS NULL OR scan_interval_seconds >= 300),
    next_scan_at          timestamptz,
    last_scan_at          timestamptz,
    inactive_after_misses integer NOT NULL DEFAULT 3 CHECK (inactive_after_misses BETWEEN 1 AND 20),
    notify_baseline       boolean NOT NULL DEFAULT false,
    baseline_done         boolean NOT NULL DEFAULT false,
    created_by            uuid REFERENCES users (id),
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX projects_due_idx ON projects (next_scan_at) WHERE status = 'active' AND scan_interval_seconds IS NOT NULL;

CREATE TABLE targets (
    id                 uuid PRIMARY KEY,
    project_id         uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    type               text NOT NULL CHECK (type IN ('root_domain', 'subdomain', 'ip_address', 'cidr')),
    value              text NOT NULL,
    include_subdomains boolean NOT NULL DEFAULT true,
    created_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, type, value)
);

CREATE TABLE scope_exclusions (
    id         uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind       text NOT NULL CHECK (kind IN ('domain', 'ip', 'cidr')),
    value      text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, kind, value)
);

-- ---------- tools and credentials ----------
-- Descriptors live in code; this table holds the operator's global choices.
CREATE TABLE tools (
    id         text PRIMARY KEY,
    enabled    boolean NOT NULL DEFAULT true,
    config     jsonb NOT NULL DEFAULT '{}'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE project_tools (
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    tool_id    text NOT NULL REFERENCES tools (id),
    enabled    boolean NOT NULL,
    PRIMARY KEY (project_id, tool_id)
);

CREATE TABLE workers (
    id                text PRIMARY KEY,
    hostname          text NOT NULL,
    version           text NOT NULL,
    started_at        timestamptz NOT NULL DEFAULT now(),
    last_heartbeat_at timestamptz NOT NULL DEFAULT now(),
    slots_total       integer NOT NULL,
    slots_used        integer NOT NULL DEFAULT 0,
    cpus              double precision NOT NULL DEFAULT 0,
    memory_bytes      bigint NOT NULL DEFAULT 0
);

-- What each worker actually has installed (detected at start-up, never assumed).
CREATE TABLE tool_status (
    worker_id  text NOT NULL REFERENCES workers (id) ON DELETE CASCADE,
    tool_id    text NOT NULL,
    installed  boolean NOT NULL,
    version    text NOT NULL DEFAULT '',
    error      text NOT NULL DEFAULT '',
    details    jsonb NOT NULL DEFAULT '{}'::jsonb,
    checked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (worker_id, tool_id)
);

-- Provider API keys. "secret" is an envelope-encrypted blob; plaintext is never stored.
CREATE TABLE credentials (
    id         uuid PRIMARY KEY,
    provider   text NOT NULL UNIQUE,
    secret     bytea NOT NULL,
    key_count  integer NOT NULL,
    hint       text NOT NULL DEFAULT '',
    updated_by uuid REFERENCES users (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- ---------- scans (the queue unit) ----------
CREATE TABLE scans (
    id               uuid PRIMARY KEY,
    project_id       uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    trigger          text NOT NULL CHECK (trigger IN ('manual', 'schedule')),
    state            text NOT NULL CHECK (state IN ('QUEUED', 'RUNNING', 'COMPLETED', 'PARTIALLY_COMPLETED', 'FAILED', 'CANCELLED', 'TIMED_OUT')),
    is_baseline      boolean NOT NULL DEFAULT false,
    requested_by     uuid REFERENCES users (id),
    priority         integer NOT NULL DEFAULT 0,
    attempt          integer NOT NULL DEFAULT 0,
    max_attempts     integer NOT NULL DEFAULT 2,
    timeout_seconds  integer NOT NULL DEFAULT 1800,
    cancel_requested boolean NOT NULL DEFAULT false,
    worker_id        text,
    lease_expires_at timestamptz,
    current_step     text NOT NULL DEFAULT '',
    error            text NOT NULL DEFAULT '',
    stats            jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at       timestamptz NOT NULL DEFAULT now(),
    started_at       timestamptz,
    finished_at      timestamptz
);
-- A project never has two active scans: overlap is impossible, not merely unlikely.
CREATE UNIQUE INDEX scans_one_active_per_project ON scans (project_id) WHERE state IN ('QUEUED', 'RUNNING');
CREATE INDEX scans_queue_idx ON scans (priority DESC, created_at) WHERE state = 'QUEUED';
CREATE INDEX scans_lease_idx ON scans (lease_expires_at) WHERE state = 'RUNNING';
CREATE INDEX scans_project_idx ON scans (project_id, id DESC);

CREATE TABLE tool_executions (
    id           uuid PRIMARY KEY,
    scan_id      uuid NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    seq          integer NOT NULL,
    module_id    text NOT NULL,
    tool_id      text NOT NULL,
    input        text NOT NULL DEFAULT '',
    tool_version text NOT NULL DEFAULT '',
    state        text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED', 'TIMED_OUT', 'SKIPPED', 'CANCELLED')),
    detail       text NOT NULL DEFAULT '',
    started_at   timestamptz,
    finished_at  timestamptz,
    exit_code    integer,
    findings     integer NOT NULL DEFAULT 0,
    rejected     integer NOT NULL DEFAULT 0,
    error        text NOT NULL DEFAULT '',
    stderr_tail  text NOT NULL DEFAULT ''
);
CREATE INDEX tool_executions_scan_idx ON tool_executions (scan_id, seq);
CREATE INDEX tool_executions_tool_idx ON tool_executions (tool_id, id DESC);

-- ---------- inventory ----------
CREATE TABLE assets (
    id               uuid PRIMARY KEY,
    project_id       uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    type             text NOT NULL CHECK (type IN ('root_domain', 'subdomain', 'ip_address', 'dns_record')),
    value            text NOT NULL,
    root_domain      text NOT NULL DEFAULT '',
    status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
    verification     text NOT NULL DEFAULT 'unverified' CHECK (verification IN ('unverified', 'verified')),
    scope_status     text NOT NULL CHECK (scope_status IN ('in_scope', 'out_of_scope', 'excluded')),
    first_seen_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at     timestamptz NOT NULL DEFAULT now(),
    last_verified_at timestamptz,
    missed_checks    integer NOT NULL DEFAULT 0,
    -- Incremented on every active<->inactive flip; part of event de-duplication keys.
    generation       integer NOT NULL DEFAULT 0,
    first_scan_id    uuid,
    attributes       jsonb NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (project_id, type, value)
);
CREATE INDEX assets_project_type_idx ON assets (project_id, type, status);
CREATE INDEX assets_first_seen_idx ON assets (project_id, first_seen_at DESC);
CREATE INDEX assets_value_idx ON assets (value text_pattern_ops);

-- Permanent attribution: one row per independent source, never overwritten by de-duplication.
CREATE TABLE asset_sources (
    asset_id          uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    tool_id           text NOT NULL,
    provider          text NOT NULL DEFAULT '',
    first_seen_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at      timestamptz NOT NULL DEFAULT now(),
    observation_count integer NOT NULL DEFAULT 1,
    PRIMARY KEY (asset_id, tool_id, provider)
);

CREATE TABLE asset_relationships (
    from_asset_id uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    to_asset_id   uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    type          text NOT NULL,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (from_asset_id, to_asset_id, type)
);
CREATE INDEX asset_relationships_to_idx ON asset_relationships (to_asset_id);

-- Append-only history. (Monthly partitioning is deferred until volume is measured.)
CREATE TABLE observations (
    id                uuid PRIMARY KEY,
    project_id        uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    scan_id           uuid NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    tool_execution_id uuid,
    asset_id          uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    tool_id           text NOT NULL,
    provider          text NOT NULL DEFAULT '',
    observed_at       timestamptz NOT NULL DEFAULT now(),
    attributes        jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX observations_asset_idx ON observations (asset_id, id DESC);
CREATE INDEX observations_scan_idx ON observations (scan_id);

-- ---------- events and notifications ----------
CREATE TABLE events (
    id          uuid PRIMARY KEY,
    project_id  uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    type        text NOT NULL,
    severity    text NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    asset_id    uuid REFERENCES assets (id) ON DELETE CASCADE,
    scan_id     uuid REFERENCES scans (id) ON DELETE CASCADE,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    summary     text NOT NULL,
    previous    jsonb NOT NULL DEFAULT '{}'::jsonb,
    current     jsonb NOT NULL DEFAULT '{}'::jsonb,
    source      jsonb NOT NULL DEFAULT '{}'::jsonb,
    baseline    boolean NOT NULL DEFAULT false,
    dedup_key   text NOT NULL,
    UNIQUE (project_id, dedup_key)
);
CREATE INDEX events_project_idx ON events (project_id, id DESC);
CREATE INDEX events_asset_idx ON events (asset_id, id DESC);
CREATE INDEX events_scan_idx ON events (scan_id);

CREATE TABLE notification_channels (
    id           uuid PRIMARY KEY,
    project_id   uuid REFERENCES projects (id) ON DELETE CASCADE, -- NULL = all projects
    kind         text NOT NULL CHECK (kind IN ('mattermost', 'telegram', 'webhook')),
    name         text NOT NULL,
    enabled      boolean NOT NULL DEFAULT true,
    config       jsonb NOT NULL DEFAULT '{}'::jsonb, -- non-secret settings only
    secret       bytea NOT NULL,                     -- encrypted webhook URL or bot token
    hint         text NOT NULL DEFAULT '',
    event_types  text[] NOT NULL DEFAULT '{}',       -- empty = default set
    min_severity text NOT NULL DEFAULT 'low' CHECK (min_severity IN ('info', 'low', 'medium', 'high', 'critical')),
    created_by   uuid REFERENCES users (id),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

-- Transactional outbox: rows are written in the same transaction as the events they report.
CREATE TABLE notification_deliveries (
    id              uuid PRIMARY KEY,
    channel_id      uuid NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
    project_id      uuid REFERENCES projects (id) ON DELETE CASCADE,
    scan_id         uuid REFERENCES scans (id) ON DELETE CASCADE,
    kind            text NOT NULL CHECK (kind IN ('scan', 'test')),
    state           text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING', 'SENDING', 'DELIVERED', 'FAILED', 'DEAD')),
    event_count     integer NOT NULL DEFAULT 0,
    body            text NOT NULL,
    attempt         integer NOT NULL DEFAULT 0,
    max_attempts    integer NOT NULL DEFAULT 5,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    lease_until     timestamptz,
    last_error      text NOT NULL DEFAULT '',
    response_code   integer,
    created_at      timestamptz NOT NULL DEFAULT now(),
    delivered_at    timestamptz
);
-- One message per channel per scan: re-processing a scan can never notify twice.
CREATE UNIQUE INDEX notification_deliveries_scan_key ON notification_deliveries (channel_id, scan_id) WHERE kind = 'scan';
CREATE INDEX notification_deliveries_due_idx ON notification_deliveries (next_attempt_at) WHERE state IN ('PENDING', 'FAILED');
CREATE INDEX notification_deliveries_recent_idx ON notification_deliveries (id DESC);

-- +goose Down
DROP TABLE notification_deliveries;
DROP TABLE notification_channels;
DROP TABLE events;
DROP TABLE observations;
DROP TABLE asset_relationships;
DROP TABLE asset_sources;
DROP TABLE assets;
DROP TABLE tool_executions;
DROP TABLE scans;
DROP TABLE credentials;
DROP TABLE tool_status;
DROP TABLE workers;
DROP TABLE project_tools;
DROP TABLE tools;
DROP TABLE scope_exclusions;
DROP TABLE targets;
DROP TABLE projects;
