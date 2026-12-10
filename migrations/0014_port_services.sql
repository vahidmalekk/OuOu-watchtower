-- +goose Up
-- What a service scan found on a host's open ports that are not web servers: for each port the
-- protocol, the program and version when recognised, and the output of the check scripts.
ALTER TABLE host_profiles
    ADD COLUMN port_services       jsonb NOT NULL DEFAULT '[]',
    ADD COLUMN services_checked_at timestamptz;

-- +goose Down
ALTER TABLE host_profiles DROP COLUMN port_services, DROP COLUMN services_checked_at;
