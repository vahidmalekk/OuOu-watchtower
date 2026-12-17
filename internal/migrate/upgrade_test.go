package migrate

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The upgrade check. It replaces a shell script that printed its findings and exited 0 whatever
// they were (independent review of 17 December 2026, release blocker 3). Here every unexpected
// result fails the test, and with it the command that runs it (scripts/validate-upgrade.sh).
//
// What it checks, on a throwaway database:
//   - a database at the version before the review's migrations (19), holding rows in every table a
//     scan or a person writes, is upgraded by the path an installation uses (Run);
//   - it arrives at the newest version, and every migration in between was applied;
//   - every row that existed is still there and unchanged in every column that existed (whole rows
//     are compared, not counts or a digest of chosen fields);
//   - the new columns hold the values the application expects for old rows;
//   - the Down sections apply in order back to 19 and leave the old rows unchanged, and the upgrade
//     can then be applied again.

// before is the schema version an existing installation has before the review's migrations.
const before = 19

// fill writes rows as an installation at version 19 holds them.
const fill = `
INSERT INTO users (id, email, display_name, password_hash, role) VALUES (uuidv7(), 'analyst@example.com', 'Analyst', 'x', 'operator');
INSERT INTO projects (id, name, slug, tags, timezone, max_intrusiveness, inactive_after_misses, baseline_done)
  SELECT uuidv7(), 'P' || g, 'p' || g, '{}', 'UTC', 3, 3, true FROM generate_series(1, 3) g;
INSERT INTO targets (id, project_id, type, value, include_subdomains) SELECT uuidv7(), id, 'root_domain', slug || '.example', true FROM projects;
INSERT INTO scans (id, project_id, trigger, state, attempt, started_at) SELECT uuidv7(), id, 'schedule', 'RUNNING', 1, now() FROM projects WHERE slug = 'p1';
INSERT INTO scans (id, project_id, trigger, state, attempt, started_at, finished_at, stats)
  SELECT uuidv7(), id, 'schedule', 'COMPLETED', 1, now(), now(), '{"events": {"ASSET_DISCOVERED": 2}}' FROM projects;
INSERT INTO assets (id, project_id, type, value, root_domain, status, verification, scope_status, attributes)
  SELECT uuidv7(), p.id, 'subdomain', 'h' || g || '.' || p.slug || '.example', p.slug || '.example', 'active', 'verified', 'in_scope', jsonb_build_object('n', g)
  FROM projects p, generate_series(1, 400) g;
INSERT INTO host_profiles (asset_id, project_id, ips, ports, http_up, http_status, ports_checked_at, http_checked_at)
  SELECT id, project_id, '{203.0.113.9}', '{80,443}', true, 200, now(), now() FROM assets;
INSERT INTO asset_sources (asset_id, tool_id, provider, observation_count) SELECT id, 'subfinder', 'crtsh', 7 FROM assets;
INSERT INTO events (id, project_id, type, severity, asset_id, scan_id, summary, dedup_key)
  SELECT uuidv7(), a.project_id, 'ASSET_DISCOVERED', 'medium', a.id, (SELECT s.id FROM scans s WHERE s.project_id = a.project_id AND s.state = 'COMPLETED'),
         'New subdomain ' || a.value, 'k' || a.id FROM assets a WHERE (a.attributes->>'n')::int <= 50;
INSERT INTO alert_closures (event_id, closed_by, reason) SELECT e.id, (SELECT id FROM users LIMIT 1), 'expected' FROM events e LIMIT 20;
INSERT INTO vulnerabilities (id, project_id, asset_id, template_id, matcher, matched_at, endpoint, name, severity, triage, triage_note)
  SELECT uuidv7(), a.project_id, a.id, 'exposed-config', '', 'http://' || a.value || '/.env', 'http://' || a.value, 'Exposed configuration file', 'medium', 'accepted_risk', 'known'
  FROM assets a WHERE (a.attributes->>'n')::int <= 30;
INSERT INTO notification_channels (id, kind, name, enabled, config, secret, event_types, min_severity) VALUES (uuidv7(), 'webhook', 'c', true, '{}', '\x00', '{}', 'low');
INSERT INTO notification_deliveries (id, channel_id, kind, body) SELECT uuidv7(), id, 'scan', 'queued before the upgrade' FROM notification_channels;
`

// tableState is every row of every table, as text, restricted to the columns in cols[table].
type tableState map[string][]string

func columns(t *testing.T, db *sql.DB) map[string][]string {
	t.Helper()
	rows, err := db.Query(`SELECT table_name, column_name FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name <> 'goose_db_version' ORDER BY table_name, ordinal_position`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			t.Fatal(err)
		}
		out[table] = append(out[table], column)
	}
	return out
}

func state(t *testing.T, db *sql.DB, cols map[string][]string) tableState {
	t.Helper()
	out := tableState{}
	for table, names := range cols {
		quoted := make([]string, len(names))
		for i, n := range names {
			quoted[i] = "'" + n + "', t." + pgx.Identifier{n}.Sanitize()
		}
		rows, err := db.Query("SELECT jsonb_build_object(" + strings.Join(quoted, ", ") + ")::text FROM " + pgx.Identifier{table}.Sanitize() + " t")
		if err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		list := []string{}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			list = append(list, s)
		}
		rows.Close()
		sort.Strings(list)
		out[table] = list
	}
	return out
}

// differences lists, per table, how many rows are missing and how many are new or changed.
func differences(want, got tableState) []string {
	var out []string
	for table, w := range want {
		g := got[table]
		in := func(list []string) map[string]int {
			m := map[string]int{}
			for _, s := range list {
				m[s]++
			}
			return m
		}
		wm, gm := in(w), in(g)
		missing, extra := 0, 0
		for s, n := range wm {
			if gm[s] < n {
				missing += n - gm[s]
			}
		}
		for s, n := range gm {
			if wm[s] < n {
				extra += n - wm[s]
			}
		}
		if missing > 0 || extra > 0 {
			out = append(out, fmt.Sprintf("%s: %d of %d rows missing or changed, %d rows new or changed", table, missing, len(w), extra))
		}
	}
	sort.Strings(out)
	return out
}

func TestUpgradeOfADatabaseWithDataKeepsEveryRow(t *testing.T) {
	base := os.Getenv("WATCHTOWER_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("WATCHTOWER_TEST_DATABASE_URL not set; run scripts/dev.sh gotest")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	name := fmt.Sprintf("wt_upgrade_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
	u, _ := url.Parse(base)
	u.Path = "/" + name
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p, err := provider(db)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := Expected()
	if err != nil || expected <= before {
		t.Fatalf("newest migration %d (%v)", expected, err)
	}

	// An installation at version 19, with data.
	if _, err := p.UpTo(ctx, before); err != nil {
		t.Fatalf("migrate to %d: %v", before, err)
	}
	if _, err := db.Exec(fill); err != nil {
		t.Fatalf("fill: %v", err)
	}
	cols := columns(t, db)
	old := state(t, db, cols)
	for _, table := range []string{"users", "projects", "targets", "scans", "assets", "host_profiles", "asset_sources", "events", "alert_closures",
		"vulnerabilities", "notification_channels", "notification_deliveries"} {
		if len(old[table]) == 0 {
			t.Fatalf("the fixture left %s empty: the comparison would prove nothing about it", table)
		}
	}

	// The upgrade, by the path an installation uses.
	res, err := Run(ctx, u.String(), "watchtower_app", "apppassword0123456789")
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	var want []int64
	for v := int64(before + 1); v <= expected; v++ {
		want = append(want, v)
	}
	if res.Version != expected || !slices.Equal(res.Applied, want) {
		t.Fatalf("upgrade reached version %d having applied %v; want %d and %v", res.Version, res.Applied, expected, want)
	}
	if d := differences(old, state(t, db, cols)); len(d) > 0 {
		t.Errorf("rows that existed before the upgrade are not as they were:\n  %s", strings.Join(d, "\n  "))
	}

	// What the application expects of old rows in the new columns, and of the new objects.
	for what, check := range map[string]struct{ query, want string }{
		"a scan that was running has no saved state and no recovery status": {
			`SELECT count(*) FILTER (WHERE snapshot_at IS NULL AND snapshot_rows IS NULL AND recovery = '') || ' of ' || count(*) FROM scans`, "4 of 4"},
		"host profiles start with no missed checks": {
			`SELECT count(*) FILTER (WHERE port_misses = '{}'::jsonb AND http_misses = 0) || ' of ' || count(*) FROM host_profiles`, "1200 of 1200"},
		"a delivery queued before the upgrade keeps its number of attempts": {
			`SELECT max_attempts::text FROM notification_deliveries WHERE body = 'queued before the upgrade'`, "5"},
		"a delivery queued after the upgrade is tried for about three hours": {
			`INSERT INTO notification_deliveries (id, channel_id, kind, body) SELECT uuidv7(), id, 'scan', 'new' FROM notification_channels RETURNING max_attempts::text`, "12"},
		"the state saved before a scan survives a crash of the database server (a logged table)": {
			`SELECT relpersistence::text FROM pg_class WHERE relname = 'scan_snapshots'`, "p"},
		"the application role may write the saved state": {
			`SELECT has_table_privilege('watchtower_app', 'scan_snapshots', 'INSERT, UPDATE, DELETE')::text`, "true"},
	} {
		var got string
		if err := db.QueryRow(check.query).Scan(&got); err != nil || got != check.want {
			t.Errorf("%s: got %q, want %q (%v)", what, got, check.want, err)
		}
	}
	if _, err := db.Exec(`DELETE FROM notification_deliveries WHERE body = 'new'`); err != nil {
		t.Fatal(err)
	}

	// The check must be able to fail: one changed value in one row is a difference.
	if _, err := db.Exec(`UPDATE assets SET status = 'inactive' WHERE id = (SELECT id FROM assets ORDER BY id LIMIT 1)`); err != nil {
		t.Fatal(err)
	}
	if d := differences(old, state(t, db, cols)); len(d) != 1 || !strings.HasPrefix(d[0], "assets: 1 of 1200 rows missing or changed") {
		t.Fatalf("one changed row was reported as %q: the comparison does not work", d)
	}
	if _, err := db.Exec(`UPDATE assets SET status = 'active' WHERE status = 'inactive'`); err != nil {
		t.Fatal(err)
	}

	// The Down sections, newest first, back to where the installation was; then up again.
	if _, err := p.DownTo(ctx, before); err != nil {
		t.Fatalf("down to %d: %v", before, err)
	}
	if v, err := p.GetDBVersion(ctx); err != nil || v != before {
		t.Fatalf("after down: version %d (%v)", v, err)
	}
	if d := differences(old, state(t, db, columns(t, db))); len(d) > 0 {
		t.Errorf("after the Down sections the old rows are not as they were:\n  %s", strings.Join(d, "\n  "))
	}
	if got := columns(t, db); !slices.Equal(got["scans"], cols["scans"]) || !slices.Equal(got["host_profiles"], cols["host_profiles"]) || got["scan_snapshots"] != nil {
		t.Error("after the Down sections the schema is not the schema of version 19")
	}
	if res, err := Run(ctx, u.String(), "watchtower_app", "apppassword0123456789"); err != nil || res.Version != expected {
		t.Fatalf("second upgrade: version %d (%v)", res.Version, err)
	}
	if d := differences(old, state(t, db, cols)); len(d) > 0 {
		t.Errorf("after down and up again the old rows are not as they were:\n  %s", strings.Join(d, "\n  "))
	}
}
