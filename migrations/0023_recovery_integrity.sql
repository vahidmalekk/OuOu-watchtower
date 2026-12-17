-- +goose Up
-- Recovery of an interrupted scan, made dependable (independent review of 17 December 2026).
--
-- 1. The state saved before a scan is no longer kept out of the write-ahead log. As an unlogged
--    table it was emptied by PostgreSQL after any unclean shutdown of the database server, which is
--    exactly when scans are interrupted. A scan that starts again then had nothing to go back to.
--    The cost is write-ahead log for one copy of a project's inventory per scan.
ALTER TABLE scan_snapshots SET LOGGED;

-- 2. More is saved:
--    sources, relationships: how often each source reported a host, and how hosts relate. A scan
--        that ran again counted every source twice.
--    closure: an alert of the interrupted run that a person closed. The run that follows writes
--        the alert again; the decision (who, when, why) is put back on it.
--    triage: the same for a person's triage of a finding that the interrupted run had opened.
ALTER TABLE scan_snapshots DROP CONSTRAINT scan_snapshots_kind_check;
ALTER TABLE scan_snapshots ADD CONSTRAINT scan_snapshots_kind_check
    CHECK (kind IN ('asset', 'profile', 'vulnerability', 'vhost', 'sources', 'relationships', 'added_target', 'closure', 'triage'));

-- 3. What recovery did for a scan, so that it can be shown:
--    ''         the scan ran once, or has not run yet
--    'restored' it was interrupted and started again from the state saved before it
--    'lost'     it was interrupted and the saved state was gone or incomplete: the scan failed, and
--               the project's next scan sets a new starting point (projects.baseline_done = false)
ALTER TABLE scans ADD COLUMN recovery text NOT NULL DEFAULT '' CHECK (recovery IN ('', 'restored', 'lost'));

-- 4. A state saved before this migration lacks the sources and relationships that are saved from
--    now on. Restoring it would delete every source and relationship of its project and put none
--    back. Such a state counts as lost: the scan fails if it runs again, and the project's next scan
--    sets a new starting point. (Only databases at version 20-22 can hold one; an installation at
--    version 19 gets 0020-0023 together and has none.)
UPDATE scans SET snapshot_rows = NULL WHERE snapshot_at IS NOT NULL;

-- +goose Down
ALTER TABLE scans DROP COLUMN recovery;
DELETE FROM scan_snapshots WHERE kind IN ('sources', 'relationships', 'closure', 'triage');
ALTER TABLE scan_snapshots DROP CONSTRAINT scan_snapshots_kind_check;
ALTER TABLE scan_snapshots ADD CONSTRAINT scan_snapshots_kind_check
    CHECK (kind IN ('asset', 'profile', 'vulnerability', 'vhost', 'added_target'));
ALTER TABLE scan_snapshots SET UNLOGGED;
