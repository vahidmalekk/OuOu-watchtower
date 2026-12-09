-- +goose Up
-- Virtual hosts: a hostname that a web server address answers for although DNS does not point the
-- name at that address. kind says which case it is:
--   hidden  the name does not resolve in DNS at all
--   origin  the name resolves elsewhere (typically to a CDN) and this address serves it directly
CREATE TABLE host_vhosts (
    id            uuid PRIMARY KEY,
    project_id    uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    asset_id      uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,  -- the hostname
    ip            text NOT NULL,
    port          integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    scheme        text NOT NULL CHECK (scheme IN ('http', 'https')),
    kind          text NOT NULL CHECK (kind IN ('hidden', 'origin')),
    status        integer NOT NULL,          -- HTTP status of the answer
    title         text NOT NULL DEFAULT '',
    bytes         integer NOT NULL DEFAULT 0,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    scan_id       uuid REFERENCES scans (id) ON DELETE SET NULL,  -- the scan that last saw it
    UNIQUE (asset_id, ip, port)
);
CREATE INDEX host_vhosts_project_idx ON host_vhosts (project_id, ip, port);

-- +goose Down
DROP TABLE host_vhosts;
