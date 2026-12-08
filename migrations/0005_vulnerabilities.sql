-- +goose Up
-- Findings of vulnerability checks (Nuclei). One row per host + template + matcher + place it matched;
-- a row is kept when the finding disappears (status 'resolved') so that its history stays visible.
CREATE TABLE vulnerabilities (
    id            uuid PRIMARY KEY,
    project_id    uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    asset_id      uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,   -- the hostname
    template_id   text NOT NULL,
    matcher       text NOT NULL DEFAULT '',
    matched_at    text NOT NULL,
    name          text NOT NULL,
    severity      text NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    description   text NOT NULL DEFAULT '',
    tags          text[] NOT NULL DEFAULT '{}',
    refs          text[] NOT NULL DEFAULT '{}',
    extracted     text[] NOT NULL DEFAULT '{}',
    status        text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    generation    integer NOT NULL DEFAULT 1,   -- incremented each time a resolved finding comes back
    misses        integer NOT NULL DEFAULT 0,   -- consecutive completed checks that no longer reported it
    first_scan_id uuid REFERENCES scans (id) ON DELETE SET NULL,
    last_scan_id  uuid REFERENCES scans (id) ON DELETE SET NULL,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    resolved_at   timestamptz,
    UNIQUE (asset_id, template_id, matcher, matched_at)
);
CREATE INDEX vulnerabilities_project_idx ON vulnerabilities (project_id, status);
CREATE INDEX vulnerabilities_scan_idx ON vulnerabilities (last_scan_id);

ALTER TABLE host_profiles
    ADD COLUMN vuln_checked_at timestamptz,
    ADD COLUMN vuln_scan_id uuid;

-- From which severity a channel reports vulnerabilities; 'off' = never.
ALTER TABLE notification_channels
    ADD COLUMN vuln_min_severity text NOT NULL DEFAULT 'medium'
        CHECK (vuln_min_severity IN ('off', 'info', 'low', 'medium', 'high', 'critical'));

-- +goose Down
ALTER TABLE notification_channels DROP COLUMN vuln_min_severity;
ALTER TABLE host_profiles DROP COLUMN vuln_checked_at, DROP COLUMN vuln_scan_id;
DROP TABLE vulnerabilities;
