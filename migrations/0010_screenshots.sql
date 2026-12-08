-- +goose Up
-- One current screenshot per host: the page as a browser first rendered it. A failed attempt keeps
-- the previous picture and records why the new one could not be taken.
CREATE TABLE host_screenshots (
    asset_id   uuid PRIMARY KEY REFERENCES assets (id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    url        text NOT NULL DEFAULT '',
    image      bytea,                       -- JPEG; NULL while no attempt has succeeded
    bytes      integer NOT NULL DEFAULT 0,
    taken_at   timestamptz,                 -- when image was taken
    scan_id    uuid REFERENCES scans (id) ON DELETE SET NULL,
    tried_at   timestamptz NOT NULL DEFAULT now(),
    error      text NOT NULL DEFAULT ''     -- why the last attempt failed; '' when it succeeded
);
CREATE INDEX host_screenshots_project_idx ON host_screenshots (project_id, taken_at DESC);

-- +goose Down
DROP TABLE host_screenshots;
