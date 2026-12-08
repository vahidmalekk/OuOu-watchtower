-- +goose Up
-- What is known about a hostname beyond DNS: where it points, whether a CDN/WAF fronts it, whether it
-- answers HTTP, which ports are open and which technologies were recognised. One row per hostname asset.
CREATE TABLE host_profiles (
    asset_id         uuid PRIMARY KEY REFERENCES assets (id) ON DELETE CASCADE,
    project_id       uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    ips              text[] NOT NULL DEFAULT '{}',
    cdn_checked      boolean NOT NULL DEFAULT false,
    cdn_name         text NOT NULL DEFAULT '',   -- '' = not behind a recognised CDN or WAF
    http_checked_at  timestamptz,
    http_up          boolean,                    -- NULL = never probed
    http_status      integer,
    http_url         text NOT NULL DEFAULT '',
    http_title       text NOT NULL DEFAULT '',
    http_server      text NOT NULL DEFAULT '',
    http_endpoints   jsonb NOT NULL DEFAULT '[]'::jsonb,
    ports_checked_at timestamptz,
    ports_skipped    text NOT NULL DEFAULT '',   -- why no port scan was done (for example "behind Cloudflare")
    ports            integer[] NOT NULL DEFAULT '{}',
    tech             text[] NOT NULL DEFAULT '{}',
    -- Lower-case names used for filtering: recognised technologies plus services guessed from open ports.
    services         text[] NOT NULL DEFAULT '{}',
    updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX host_profiles_project_idx ON host_profiles (project_id);
CREATE INDEX host_profiles_services_idx ON host_profiles USING gin (services);
CREATE INDEX host_profiles_ports_idx ON host_profiles USING gin (ports);

-- +goose Down
DROP TABLE host_profiles;
