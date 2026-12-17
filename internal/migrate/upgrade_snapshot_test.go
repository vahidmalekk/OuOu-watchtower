package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/watchtower-easm/watchtower/internal/scansnap"
)

// A database already at version 20-22 can hold the saved state of a scan that waits to run again
// when 0023 is applied. That state was saved before 0023 added sources and relationships to what is
// saved; restoring it would delete every source and relationship of the project and put nothing
// back. 0023 must make such a state count as lost. (Final review of 17 December 2026, C-1.)
func TestAStateSavedBefore0023IsNotRestoredOverSourcesAndRelationships(t *testing.T) {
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
	name := fmt.Sprintf("wt_upgrade22_%d", time.Now().UnixNano())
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
	if _, err := p.UpTo(ctx, 22); err != nil {
		t.Fatal(err)
	}
	project, scan, a1, a2 := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO projects (id, name, slug, tags, timezone, max_intrusiveness, inactive_after_misses, baseline_done) VALUES ($1, 'P', 'p', '{}', 'UTC', 1, 3, true)`, []any{project}},
		{`INSERT INTO assets (id, project_id, type, value, scope_status) VALUES ($1, $3, 'subdomain', 'a.p.example', 'in_scope'), ($2, $3, 'ip_address', '203.0.113.1', 'out_of_scope')`, []any{a1, a2, project}},
		{`INSERT INTO asset_sources (asset_id, tool_id, provider, observation_count) VALUES ($1, 'subfinder', 'crtsh', 9)`, []any{a1}},
		{`INSERT INTO asset_relationships (from_asset_id, to_asset_id, type) VALUES ($1, $2, 'resolves_to')`, []any{a1, a2}},
		// A scan that saved the state as version 20-22 did (four kinds), and was then handed back.
		{`INSERT INTO scans (id, project_id, trigger, state, attempt, started_at) VALUES ($1, $2, 'schedule', 'QUEUED', 0, now())`, []any{scan, project}},
		{`INSERT INTO scan_snapshots (scan_id, kind, row_id, data) SELECT $1, 'asset', a.id, jsonb_build_object('status', a.status, 'verification', a.verification,
		   'scope_status', a.scope_status, 'last_seen_at', a.last_seen_at, 'last_verified_at', a.last_verified_at, 'missed_checks', a.missed_checks,
		   'generation', a.generation, 'attributes', a.attributes) FROM assets a WHERE a.project_id = $2`, []any{scan, project}},
		{`UPDATE scans SET snapshot_at = now(), snapshot_rows = 2 WHERE id = $1`, []any{scan}},
	} {
		if _, err := db.ExecContext(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	if _, err := Run(ctx, u.String(), "watchtower_app", "apppassword0123456789"); err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := scansnap.Prepare(ctx, pool, scan, project); !errors.Is(err, scansnap.ErrLost) {
		t.Errorf("restoring a state saved before 0023: err=%v, want ErrLost", err)
	}
	var sources, relationships int
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM asset_sources), (SELECT count(*) FROM asset_relationships)`).Scan(&sources, &relationships); err != nil {
		t.Fatal(err)
	}
	if sources != 1 || relationships != 1 {
		t.Errorf("after the attempt: %d sources, %d relationships; want 1 and 1", sources, relationships)
	}
}
