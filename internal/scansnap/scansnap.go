// Package scansnap saves the state a scan compares its results with, and puts it back when the scan
// has to start again.
//
// A scan writes its results while it runs, and change events come from comparing those results with
// what was stored before. A scan that is interrupted and run again must therefore not see its own
// half-written results as "what was stored before": a port the first run found open would be known
// by the second run and never reported; a host the first run missed would be counted as missing
// twice for one scan.
//
// Take saves, per project: every asset's status fields, every host profile, every finding and every
// virtual host. Restore puts them back and removes what the interrupted run added (assets, events,
// observations, sightings, targets it added itself), so that the next run starts from exactly the
// state the first one started from and produces the events an uninterrupted scan would have.
//
// The statements are written here rather than compiled by sqlc: they copy whole rows as JSON
// (to_jsonb / jsonb_populate_record), so that a column added to host_profiles or host_vhosts later
// is covered without a change here. The columns of assets and vulnerabilities that a scan changes
// are listed explicitly, because those tables also hold what people decide (a finding's triage) and
// what other tables refer to. TestRestoreBringsBackExactlyTheStateBeforeTheScan compares every
// column of every table a scan writes, and fails when a new one is missed.
package scansnap

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrLost means the saved state is gone or incomplete (PostgreSQL empties the table after a crash of
// the database server). Nothing was changed: the scan continues from the stored state as it is.
var ErrLost = errors.New("the state saved before the scan is no longer complete")

// Execer is what Drop and NoteAddedTarget need: a pool, a connection or a transaction.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Beginner starts transactions: a pool or a connection.
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

const savedKinds = `('asset', 'profile', 'vulnerability', 'vhost')`

// Prepare is called once at the start of every run of a scan. The first time it saves the project's
// state; every later time it restores that state. restored reports which happened.
func Prepare(ctx context.Context, db Beginner, scanID, projectID uuid.UUID) (restored bool, err error) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	var taken bool
	var rows *int32
	// The row lock keeps a second worker that claimed the same scan (after a lost lease) out until
	// this one has finished saving or restoring.
	if err := tx.QueryRow(ctx, `SELECT snapshot_at IS NOT NULL, snapshot_rows FROM scans WHERE id = $1 FOR UPDATE`, scanID).Scan(&taken, &rows); err != nil {
		return false, err
	}
	if !taken {
		if err := take(ctx, tx, scanID, projectID); err != nil {
			return false, err
		}
		return false, tx.Commit(ctx)
	}
	want := int32(0)
	if rows != nil {
		want = *rows
	}
	if err := restore(ctx, tx, scanID, projectID, want); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// Abandon is for a scan that will not run again (its worker was lost and the retry limit is
// reached): the project goes back to the state before the scan, so that the next scan compares with
// a state that was reported in full, and the copy is removed. A lost copy is not an error here.
func Abandon(ctx context.Context, tx pgx.Tx, scanID, projectID uuid.UUID) error {
	var taken bool
	var rows *int32
	if err := tx.QueryRow(ctx, `SELECT snapshot_at IS NOT NULL, snapshot_rows FROM scans WHERE id = $1`, scanID).Scan(&taken, &rows); err != nil {
		return err
	}
	if taken && rows != nil {
		// A savepoint: a failed restore must not undo what the caller did in this transaction.
		sp, err := tx.Begin(ctx)
		if err != nil {
			return err
		}
		if err := restore(ctx, sp, scanID, projectID, *rows); err != nil {
			_ = sp.Rollback(ctx)
			if !errors.Is(err, ErrLost) {
				return err
			}
		} else if err := sp.Commit(ctx); err != nil {
			return err
		}
	}
	return Drop(ctx, tx, scanID)
}

// Drop removes a scan's saved state. It is called when the scan has ended.
func Drop(ctx context.Context, db Execer, scanID uuid.UUID) error {
	_, err := db.Exec(ctx, `DELETE FROM scan_snapshots WHERE scan_id = $1`, scanID)
	return err
}

// NoteAddedTarget records that the scan itself added a target to its project, so that a restore
// removes it again and the next run finds and announces it like the first one did.
func NoteAddedTarget(ctx context.Context, db Execer, scanID, targetID uuid.UUID) error {
	_, err := db.Exec(ctx, `INSERT INTO scan_snapshots (scan_id, kind, row_id) VALUES ($1, 'added_target', $2) ON CONFLICT DO NOTHING`, scanID, targetID)
	return err
}

func take(ctx context.Context, tx pgx.Tx, scanID, projectID uuid.UUID) error {
	// An earlier, incomplete copy of this scan (none in normal operation) would mix two states.
	if _, err := tx.Exec(ctx, `DELETE FROM scan_snapshots WHERE scan_id = $1`, scanID); err != nil {
		return err
	}
	for _, q := range []string{
		`INSERT INTO scan_snapshots (scan_id, kind, row_id, data)
		 SELECT $1, 'asset', a.id, jsonb_build_object('status', a.status, 'verification', a.verification,
		        'scope_status', a.scope_status, 'last_seen_at', a.last_seen_at, 'last_verified_at', a.last_verified_at,
		        'missed_checks', a.missed_checks, 'generation', a.generation, 'attributes', a.attributes)
		 FROM assets a WHERE a.project_id = $2`,
		`INSERT INTO scan_snapshots (scan_id, kind, row_id, data)
		 SELECT $1, 'profile', hp.asset_id, to_jsonb(hp) FROM host_profiles hp WHERE hp.project_id = $2`,
		`INSERT INTO scan_snapshots (scan_id, kind, row_id, data)
		 SELECT $1, 'vulnerability', v.id, to_jsonb(v) FROM vulnerabilities v WHERE v.project_id = $2`,
		`INSERT INTO scan_snapshots (scan_id, kind, row_id, data)
		 SELECT $1, 'vhost', h.id, to_jsonb(h) FROM host_vhosts h WHERE h.project_id = $2`,
	} {
		if _, err := tx.Exec(ctx, q, scanID, projectID); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE scans SET snapshot_at = now(),
		snapshot_rows = (SELECT count(*) FROM scan_snapshots WHERE scan_id = $1 AND kind IN `+savedKinds+`)
		WHERE id = $1`, scanID)
	return err
}

func restore(ctx context.Context, tx pgx.Tx, scanID, projectID uuid.UUID, want int32) error {
	var have int32
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM scan_snapshots WHERE scan_id = $1 AND kind IN `+savedKinds, scanID).Scan(&have); err != nil {
		return err
	}
	if have != want {
		return ErrLost
	}
	for _, q := range []string{
		// What the interrupted run added. Events first: they are what a person would otherwise see twice.
		`DELETE FROM events WHERE scan_id = $1 AND project_id = $2`,
		`DELETE FROM observations WHERE scan_id = $1 AND project_id = $2`,
		`DELETE FROM vulnerability_sightings s USING vulnerabilities v
		 WHERE s.scan_id = $1 AND v.id = s.vulnerability_id AND v.project_id = $2`,
		`DELETE FROM targets t USING scan_snapshots s
		 WHERE s.scan_id = $1 AND s.kind = 'added_target' AND t.id = s.row_id AND t.project_id = $2`,
		`DELETE FROM scan_snapshots WHERE scan_id = $1 AND kind = 'added_target' AND $2::uuid IS NOT NULL`,
		// Assets the run created (their profiles, sources, relationships and findings go with them).
		`DELETE FROM assets a WHERE a.project_id = $2 AND a.first_scan_id = $1
		 AND NOT EXISTS (SELECT 1 FROM scan_snapshots s WHERE s.scan_id = $1 AND s.kind = 'asset' AND s.row_id = a.id)`,
		// Assets that were there before: their status fields as they were. Only rows that differ are written.
		`UPDATE assets a
		 SET status = s.data->>'status', verification = s.data->>'verification', scope_status = s.data->>'scope_status',
		     last_seen_at = (s.data->>'last_seen_at')::timestamptz, last_verified_at = (s.data->>'last_verified_at')::timestamptz,
		     missed_checks = (s.data->>'missed_checks')::int, generation = (s.data->>'generation')::int,
		     attributes = s.data->'attributes'
		 FROM scan_snapshots s
		 WHERE s.scan_id = $1 AND s.kind = 'asset' AND a.id = s.row_id AND a.project_id = $2
		   AND (a.status, a.verification, a.scope_status, a.last_seen_at, a.last_verified_at, a.missed_checks, a.generation, a.attributes)
		       IS DISTINCT FROM
		       (s.data->>'status', s.data->>'verification', s.data->>'scope_status', (s.data->>'last_seen_at')::timestamptz,
		        (s.data->>'last_verified_at')::timestamptz, (s.data->>'missed_checks')::int, (s.data->>'generation')::int, s.data->'attributes')`,
		// Host profiles and virtual hosts: nothing refers to these rows, so they are replaced whole.
		`DELETE FROM host_profiles WHERE project_id = $2 AND $1::uuid IS NOT NULL`,
		`INSERT INTO host_profiles
		 SELECT (jsonb_populate_record(NULL::host_profiles, s.data)).*
		 FROM scan_snapshots s JOIN assets a ON a.id = s.row_id
		 WHERE s.scan_id = $1 AND s.kind = 'profile' AND a.project_id = $2`,
		`DELETE FROM host_vhosts WHERE project_id = $2 AND $1::uuid IS NOT NULL`,
		`INSERT INTO host_vhosts
		 SELECT (jsonb_populate_record(NULL::host_vhosts, s.data)).*
		 FROM scan_snapshots s JOIN assets a ON a.id = (s.data->>'asset_id')::uuid
		 WHERE s.scan_id = $1 AND s.kind = 'vhost' AND a.project_id = $2`,
		// Findings: the ones the run opened go; the others get back what a scan changes. A person's
		// triage decision is not touched, and neither are the rows that refer to a finding.
		`DELETE FROM vulnerabilities v WHERE v.project_id = $2
		 AND NOT EXISTS (SELECT 1 FROM scan_snapshots s WHERE s.scan_id = $1 AND s.kind = 'vulnerability' AND s.row_id = v.id)`,
		`UPDATE vulnerabilities v
		 SET matched_at = r.matched_at, name = r.name, severity = r.severity, description = r.description, tags = r.tags,
		     refs = r.refs, extracted = r.extracted, status = r.status, generation = r.generation, misses = r.misses,
		     first_scan_id = r.first_scan_id, last_scan_id = r.last_scan_id, first_seen_at = r.first_seen_at,
		     last_seen_at = r.last_seen_at, resolved_at = r.resolved_at, templates_version = r.templates_version,
		     engine_version = r.engine_version
		 FROM (SELECT (jsonb_populate_record(NULL::vulnerabilities, s.data)).* FROM scan_snapshots s
		       WHERE s.scan_id = $1 AND s.kind = 'vulnerability') r
		 WHERE v.id = r.id AND v.project_id = $2
		   AND (v.matched_at, v.name, v.severity, v.description, v.tags, v.refs, v.extracted, v.status, v.generation, v.misses,
		        v.first_scan_id, v.last_scan_id, v.first_seen_at, v.last_seen_at, v.resolved_at, v.templates_version, v.engine_version)
		       IS DISTINCT FROM
		       (r.matched_at, r.name, r.severity, r.description, r.tags, r.refs, r.extracted, r.status, r.generation, r.misses,
		        r.first_scan_id, r.last_scan_id, r.first_seen_at, r.last_seen_at, r.resolved_at, r.templates_version, r.engine_version)`,
	} {
		if _, err := tx.Exec(ctx, q, scanID, projectID); err != nil {
			return err
		}
	}
	return nil
}
