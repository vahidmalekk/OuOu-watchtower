-- +goose Up
-- How much work the workers take on, set in the UI. One row; a NULL column means "use the value the
-- deployment was started with" (environment or configuration file).
CREATE TABLE worker_settings (
    id                        boolean PRIMARY KEY DEFAULT true CHECK (id),
    max_concurrent_scans      integer CHECK (max_concurrent_scans BETWEEN 0 AND 16),       -- per worker; 0 = from its CPU and memory
    cluster_max_running_scans integer CHECK (cluster_max_running_scans BETWEEN 1 AND 64),  -- all workers together
    max_tools_per_scan        integer CHECK (max_tools_per_scan BETWEEN 1 AND 8),
    max_hosts_per_scan        integer CHECK (max_hosts_per_scan BETWEEN 100 AND 200000),
    tool_timeout_minutes      integer CHECK (tool_timeout_minutes BETWEEN 1 AND 240),
    scan_timeout_minutes      integer CHECK (scan_timeout_minutes BETWEEN 5 AND 1440),
    updated_at                timestamptz NOT NULL DEFAULT now(),
    updated_by                uuid REFERENCES users (id) ON DELETE SET NULL
);
INSERT INTO worker_settings (id) VALUES (true);

-- +goose Down
DROP TABLE worker_settings;
