-- +goose Up
-- What a scan compares its results with, saved when the scan first starts.
--
-- A scan stores what it finds while it runs: open ports, HTTP answers, DNS records, missed checks,
-- findings. Change events come from comparing those results with what was stored before. When a scan
-- is interrupted (the worker is restarted or killed) and run again, the second run would compare
-- with the half-written results of the first: changes found by the first run would never be
-- reported, and counters would be advanced twice for one scan.
--
-- So the state of the project is saved here when a scan first starts, and put back before the scan
-- is run again (and when a scan is given up for good after its worker was lost). The rows are
-- removed when the scan ends.
--
-- UNLOGGED: the copy is written on every scan and is only needed if that scan is interrupted, so it
-- is kept out of the write-ahead log. PostgreSQL empties an unlogged table after a crash of the
-- database server itself; scans.snapshot_rows records how many rows were saved, so that a lost copy
-- is noticed and never mistaken for "the project was empty".
CREATE UNLOGGED TABLE scan_snapshots (
    scan_id uuid NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    -- asset, profile, vulnerability, vhost: a row as it was before the scan.
    -- added_target: a target the scan itself added (TLD brute force); row_id is the target.
    kind    text NOT NULL CHECK (kind IN ('asset', 'profile', 'vulnerability', 'vhost', 'added_target')),
    row_id  uuid NOT NULL,
    data    jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (scan_id, kind, row_id)
);

ALTER TABLE scans
    ADD COLUMN snapshot_at   timestamptz,   -- when the state before the scan was saved; NULL = not yet
    ADD COLUMN snapshot_rows integer;       -- how many rows were saved

-- +goose Down
ALTER TABLE scans DROP COLUMN snapshot_at, DROP COLUMN snapshot_rows;
DROP TABLE scan_snapshots;
