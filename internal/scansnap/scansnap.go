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
// column of the tables that are saved, and fails when a new one is missed.
//
// One limit of copying rows as JSON: a state saved before a column existed has no value for it, and
// the restore writes NULL, not the column's default. A migration that adds a NOT NULL column to
// host_profiles, host_vhosts, asset_sources or asset_relationships must therefore also set it in
// scan_snapshots.data, for scans that are waiting to run again while the upgrade is applied.
//
// Not saved, on purpose: screenshots (a scan replaces the picture; nothing is compared with it) and
// audit entries (they record what was done, also by a run that was interrupted). An AI review of a
// finding that the interrupted run had opened goes with that finding and is not carried over.
package scansnap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrLost means that a scan has run before and the state saved before it is gone or incomplete.
// Nothing was changed by the call that returns it.
var ErrLost = errors.New("the state saved before the scan is no longer complete")

// ErrNotRestored wraps a failure to put the saved state back (a database error). The saved state is
// still there, and Abandon can try again.
var ErrNotRestored = errors.New("the state saved before the scan could not be put back")

// Execer is what Drop, MarkLost, RecordFailure and NoteAddedTarget need: a pool, a connection or a
// transaction.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Beginner starts transactions: a pool or a connection.
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// savedKinds are the kinds that take writes. Their number is recorded in scans.snapshot_rows, and a
// restore that finds a different number refuses to run.
const savedKinds = `('asset', 'profile', 'vulnerability', 'vhost', 'sources', 'relationships')`

// stored reports whether a scan has left results in the project: a run that writes anything to the
// inventory records an observation or an event with it.
const stored = `SELECT EXISTS (SELECT 1 FROM events WHERE scan_id = $1) OR EXISTS (SELECT 1 FROM observations WHERE scan_id = $1)`

// Prepare is called once at the start of every run of a scan, before the run writes anything. The
// first time it saves the project's state; every later time it restores that state. restored
// reports which happened.
//
// Errors: ErrLost when the scan has stored results before and there is no complete saved state to
// go back to; an error wrapping ErrNotRestored when the saved state exists and could not be put
// back; any other error when the state could not be saved, in which case nothing was written and
// the scan must not start.
func Prepare(ctx context.Context, db Beginner, scanID, projectID uuid.UUID) (restored bool, err error) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	var taken bool
	var rows *int32
	if err := lock(ctx, tx, scanID); err != nil {
		return false, err
	}
	if err := tx.QueryRow(ctx, `SELECT snapshot_at IS NOT NULL, snapshot_rows FROM scans WHERE id = $1`, scanID).Scan(&taken, &rows); err != nil {
		return false, err
	}
	if !taken {
		// No saved state is what a first run finds, and also a later run whose earlier attempt
		// ended before it wrote anything (its worker died right after claiming the scan). It is a
		// lost state when an earlier run stored results: a scan that was running, or was handed
		// back, while the server was upgraded to the version that introduced this. The attempt
		// number cannot tell these apart (a hand-back sets it back), so the stored rows do.
		var wrote bool
		if err := tx.QueryRow(ctx, stored, scanID).Scan(&wrote); err != nil {
			return false, err
		}
		if wrote {
			return false, ErrLost
		}
		if err := take(ctx, tx, scanID, projectID); err != nil {
			return false, err
		}
		return false, tx.Commit(ctx)
	}
	want := int32(-1)
	if rows != nil {
		want = *rows
	}
	if err := restore(ctx, tx, scanID, projectID, want); err != nil {
		if errors.Is(err, ErrLost) {
			return false, err
		}
		return false, fmt.Errorf("%w: %v", ErrNotRestored, err)
	}
	if _, err := tx.Exec(ctx, `UPDATE scans SET recovery = 'restored' WHERE id = $1`, scanID); err != nil {
		return false, fmt.Errorf("%w: %v", ErrNotRestored, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("%w: %v", ErrNotRestored, err)
	}
	return true, nil
}

// Abandon is for a scan that has started and will not run again: its worker was lost and the retry
// limit is reached, it was cancelled while it waited in the queue, or it could not restore its
// state. The project goes back to the state before the scan, so that the next scan compares with a
// state that was reported in full, and the saved copy is removed.
//
// lost is true when the scan had stored results and there was no complete saved state to go back
// to. Nothing was put back then; the caller records it with MarkLost.
func Abandon(ctx context.Context, tx pgx.Tx, scanID, projectID uuid.UUID) (lost bool, err error) {
	var taken bool
	var rows *int32
	if err := lock(ctx, tx, scanID); err != nil {
		return false, err
	}
	if err := tx.QueryRow(ctx, `SELECT snapshot_at IS NOT NULL, snapshot_rows FROM scans WHERE id = $1`, scanID).Scan(&taken, &rows); err != nil {
		return false, err
	}
	switch {
	case !taken:
		if err := tx.QueryRow(ctx, stored, scanID).Scan(&lost); err != nil {
			return false, err
		}
	case rows == nil:
		lost = true
	default:
		// A savepoint: a failed restore must not undo what the caller did in this transaction.
		sp, err := tx.Begin(ctx)
		if err != nil {
			return false, err
		}
		if err := restore(ctx, sp, scanID, projectID, *rows); err != nil {
			_ = sp.Rollback(ctx)
			if !errors.Is(err, ErrLost) {
				return false, err
			}
			lost = true
		} else if err := sp.Commit(ctx); err != nil {
			return false, err
		}
	}
	return lost, Drop(ctx, tx, scanID)
}

// lock keeps two transactions from saving or restoring the state of one scan at the same time (two
// workers that both hold the scan after a lost lease; a worker and the scheduler). It is held until
// the transaction ends. It is an advisory lock and not a lock on the scan's row, because the worker
// renews the scan's lease by updating that row while this runs, and saving the state of a large
// project takes longer than a renewal may wait.
func lock(ctx context.Context, tx pgx.Tx, scanID uuid.UUID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('scan-state:' || $1::text, 0))`, scanID.String())
	return err
}

// MarkLost records that a scan could not go back to the state before it. The scan says so
// (scans.recovery), and the project loses its starting point: what the interrupted run stored was
// never reported in full, so the next scan cannot report changes against it. That scan sets a new
// starting point instead, like a project's first scan.
func MarkLost(ctx context.Context, db Execer, scanID, projectID uuid.UUID) error {
	if _, err := db.Exec(ctx, `UPDATE scans SET recovery = 'lost' WHERE id = $1`, scanID); err != nil {
		return err
	}
	_, err := db.Exec(ctx, `UPDATE projects SET baseline_done = false WHERE id = $1`, projectID)
	return err
}

// LostText is what a scan says when it could not go back to the state before it.
const LostText = "This scan was interrupted and started again, but the state saved before it was no longer complete, " +
	"so what the interrupted run changed cannot be told apart from what was there before. Nothing more was changed, " +
	"and the changes stored by the interrupted run were not sent. The next scan of this project sets a new starting point."

// RecordFailure writes the "scan failed" event of a scan that ended outside a run: given up by the
// scheduler, or failed after its events had been removed with the rest of what it stored. The event
// is the one a run would have written (same key), so it is never written twice.
func RecordFailure(ctx context.Context, db Execer, scanID, projectID uuid.UUID, state, text string) error {
	sum := sha256.Sum256([]byte("SCAN_FAILED|" + scanID.String() + "|done"))
	current, _ := json.Marshal(map[string]any{"state": state, "error": text})
	_, err := db.Exec(ctx, `INSERT INTO events (id, project_id, type, severity, scan_id, summary, current, dedup_key)
		VALUES ($1, $2, 'SCAN_FAILED', 'high', $3, $4, $5, $6) ON CONFLICT (project_id, dedup_key) DO NOTHING`,
		uuid.Must(uuid.NewV7()), projectID, scanID, clip("Scan failed: "+text, 500), current, hex.EncodeToString(sum[:]))
	return err
}

func clip(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

// CancelQueued cancels a scan that waits in the queue. ok is false when the scan is not queued.
// A scan that has run before (its worker was lost, and it waits to run again) is abandoned: the
// project goes back to the state before it, because nothing of what that run stored was reported.
func CancelQueued(ctx context.Context, db Beginner, scanID uuid.UUID) (ok bool, err error) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	// This runs on the API's connections, whose statements are cut off after a short time for the
	// sake of people waiting for a page. Putting a large project back may take longer, and a
	// cancel that is cut off would fail every time it is tried.
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = 0"); err != nil {
		return false, err
	}
	var projectID uuid.UUID
	var started bool
	// The row lock keeps a worker from claiming the scan while it is being cancelled.
	err = tx.QueryRow(ctx, `SELECT project_id, started_at IS NOT NULL FROM scans WHERE id = $1 AND state = 'QUEUED' FOR UPDATE`, scanID).Scan(&projectID, &started)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	text := "Cancelled before it started."
	if started {
		lost, err := Abandon(ctx, tx, scanID, projectID)
		if err != nil {
			return false, err
		}
		text = "Cancelled while it waited to run again after an interruption. The project was put back to the state before this scan."
		if lost {
			if err := MarkLost(ctx, tx, scanID, projectID); err != nil {
				return false, err
			}
			text = "Cancelled while it waited to run again after an interruption. The state saved before it was no longer complete, " +
				"so the next scan of this project sets a new starting point."
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE scans SET state = 'CANCELLED', finished_at = now(), error = $2, current_step = '' WHERE id = $1`, scanID, text); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE tool_executions SET state = 'CANCELLED', finished_at = now(), detail = 'Not run: the scan was cancelled.'
		WHERE scan_id = $1 AND state IN ('PENDING', 'RUNNING')`, scanID); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// Carried counts the decisions of people that Reattach put back, and those it could not.
type Carried struct {
	Closures, ClosuresDropped int
	Triage, TriageDropped     int
}

// Reattach is called when a scan ends, in the transaction that stores its result. A restore saved
// the closures of alerts and the triage of findings that it removed; the run that followed wrote
// the alerts and findings again. Each decision is put on the one that took its place: the same kind
// of alert about the same asset with the same text, the same finding on the same host.
//
// A decision whose alert or finding did not come back has nothing to belong to and is counted as
// dropped: the change it was about was not found by the run that completed.
func Reattach(ctx context.Context, tx pgx.Tx, scanID, projectID uuid.UUID) (c Carried, err error) {
	var saved int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM scan_snapshots WHERE scan_id = $1 AND kind = 'closure'`, scanID).Scan(&saved); err != nil {
		return c, err
	}
	if saved > 0 {
		tag, err := tx.Exec(ctx, `
			INSERT INTO alert_closures (event_id, closed_by, closed_at, reason)
			SELECT DISTINCT ON (e.id) e.id, u.id, (s.data->>'closed_at')::timestamptz, s.data->>'reason'
			FROM scan_snapshots s
			JOIN events e ON e.scan_id = $1 AND e.project_id = $2 AND e.type = s.data->>'type'
			LEFT JOIN assets a ON a.id = e.asset_id
			LEFT JOIN users u ON u.id = (s.data->>'closed_by')::uuid
			WHERE s.scan_id = $1 AND s.kind = 'closure'
			  AND (e.dedup_key = s.data->>'dedup_key'
			       OR (a.type IS NOT DISTINCT FROM s.data->>'asset_type' AND a.value IS NOT DISTINCT FROM s.data->>'asset_value'
			           AND e.summary = s.data->>'summary'))
			ORDER BY e.id, (e.dedup_key = s.data->>'dedup_key') DESC, s.row_id
			ON CONFLICT (event_id) DO NOTHING`, scanID, projectID)
		if err != nil {
			return c, err
		}
		c.Closures = int(tag.RowsAffected())
		c.ClosuresDropped = max(saved-c.Closures, 0)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM scan_snapshots WHERE scan_id = $1 AND kind = 'triage'`, scanID).Scan(&saved); err != nil {
		return c, err
	}
	if saved > 0 {
		tag, err := tx.Exec(ctx, `
			UPDATE vulnerabilities v
			SET triage = s.data->>'triage', triage_note = s.data->>'triage_note', triage_at = (s.data->>'triage_at')::timestamptz,
			    triage_by = (SELECT u.id FROM users u WHERE u.id = (s.data->>'triage_by')::uuid)
			FROM scan_snapshots s, assets a
			WHERE s.scan_id = $1 AND s.kind = 'triage' AND v.project_id = $2 AND a.id = v.asset_id
			  AND a.type = s.data->>'asset_type' AND a.value = s.data->>'asset_value'
			  AND v.template_id = s.data->>'template_id' AND v.matcher = s.data->>'matcher' AND v.endpoint = s.data->>'endpoint'
			  AND v.triage = 'none'`, scanID, projectID)
		if err != nil {
			return c, err
		}
		c.Triage = int(tag.RowsAffected())
		c.TriageDropped = max(saved-c.Triage, 0)
	}
	return c, nil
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
		// One row per asset that has any: all its sources, and all relationships that start at it.
		`INSERT INTO scan_snapshots (scan_id, kind, row_id, data)
		 SELECT $1, 'sources', s.asset_id, jsonb_agg(to_jsonb(s))
		 FROM asset_sources s JOIN assets a ON a.id = s.asset_id WHERE a.project_id = $2 GROUP BY s.asset_id`,
		`INSERT INTO scan_snapshots (scan_id, kind, row_id, data)
		 SELECT $1, 'relationships', r.from_asset_id, jsonb_agg(to_jsonb(r))
		 FROM asset_relationships r JOIN assets a ON a.id = r.from_asset_id WHERE a.project_id = $2 GROUP BY r.from_asset_id`,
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
		// What people decided about the interrupted run's alerts and findings, before these are
		// removed: Reattach puts it on the alerts and findings that the next run writes.
		`INSERT INTO scan_snapshots (scan_id, kind, row_id, data)
		 SELECT $1, 'closure', e.id, jsonb_build_object('type', e.type, 'dedup_key', e.dedup_key, 'summary', e.summary,
		        'asset_type', a.type, 'asset_value', a.value, 'closed_by', c.closed_by, 'closed_at', c.closed_at, 'reason', c.reason)
		 FROM alert_closures c JOIN events e ON e.id = c.event_id LEFT JOIN assets a ON a.id = e.asset_id
		 WHERE e.scan_id = $1 AND e.project_id = $2
		 ON CONFLICT (scan_id, kind, row_id) DO NOTHING`,
		`INSERT INTO scan_snapshots (scan_id, kind, row_id, data)
		 SELECT $1, 'triage', v.id, jsonb_build_object('asset_type', a.type, 'asset_value', a.value, 'template_id', v.template_id,
		        'matcher', v.matcher, 'endpoint', v.endpoint, 'triage', v.triage, 'triage_note', v.triage_note,
		        'triage_by', v.triage_by, 'triage_at', v.triage_at)
		 FROM vulnerabilities v JOIN assets a ON a.id = v.asset_id
		 WHERE v.project_id = $2 AND v.triage <> 'none'
		   AND NOT EXISTS (SELECT 1 FROM scan_snapshots s WHERE s.scan_id = $1 AND s.kind = 'vulnerability' AND s.row_id = v.id)
		 ON CONFLICT (scan_id, kind, row_id) DO NOTHING`,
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
		// Sources and relationships: nothing refers to these rows, so they are replaced whole. This
		// puts back how often each source had reported a host, which a second run would count again.
		`DELETE FROM asset_sources s USING assets a WHERE a.id = s.asset_id AND a.project_id = $2 AND $1::uuid IS NOT NULL`,
		`INSERT INTO asset_sources
		 SELECT r.* FROM scan_snapshots s CROSS JOIN LATERAL jsonb_populate_recordset(NULL::asset_sources, s.data) r
		 JOIN assets a ON a.id = r.asset_id
		 WHERE s.scan_id = $1 AND s.kind = 'sources' AND a.project_id = $2`,
		`DELETE FROM asset_relationships r USING assets a WHERE a.id = r.from_asset_id AND a.project_id = $2 AND $1::uuid IS NOT NULL`,
		`INSERT INTO asset_relationships
		 SELECT r.* FROM scan_snapshots s CROSS JOIN LATERAL jsonb_populate_recordset(NULL::asset_relationships, s.data) r
		 JOIN assets f ON f.id = r.from_asset_id JOIN assets t ON t.id = r.to_asset_id
		 WHERE s.scan_id = $1 AND s.kind = 'relationships' AND f.project_id = $2`,
		// Host profiles and virtual hosts: nothing refers to these rows either.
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
