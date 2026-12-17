package store

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/watchtower-easm/watchtower/internal/config"
)

// The API's connections end a statement that runs too long; a worker's do not.
func TestSessionSettingsReachTheConnections(t *testing.T) {
	base := os.Getenv("WATCHTOWER_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("WATCHTOWER_TEST_DATABASE_URL not set; run scripts/dev.sh gotest")
	}
	if _, err := url.Parse(base); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db := config.Database{MaxConns: 2, MinConns: 0, ConnMaxLifetime: time.Minute}

	api, err := Open(ctx, base, db, 10*time.Second, APISession)
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	var timeout, idle, name string
	if err := api.QueryRow(ctx, "SELECT current_setting('statement_timeout'), current_setting('idle_in_transaction_session_timeout'), current_setting('application_name')").Scan(&timeout, &idle, &name); err != nil {
		t.Fatal(err)
	}
	if timeout != "25s" || idle != "1min" || name != "watchtower-api" {
		t.Errorf("API session: statement_timeout=%s idle_in_transaction_session_timeout=%s application_name=%s", timeout, idle, name)
	}
	// A statement that overruns is ended by the database, with the error code for a cancelled query.
	short := map[string]string{"statement_timeout": "200"}
	quick, err := Open(ctx, base, db, 10*time.Second, short)
	if err != nil {
		t.Fatal(err)
	}
	defer quick.Close()
	started := time.Now()
	_, err = quick.Exec(ctx, "SELECT pg_sleep(5)")
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "57014" || time.Since(started) > 3*time.Second {
		t.Errorf("a statement over the limit: err=%v after %s, want SQLSTATE 57014 within the limit", err, time.Since(started).Round(time.Millisecond))
	}

	worker, err := Open(ctx, base, db, 10*time.Second, WorkerSession)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	if err := worker.QueryRow(ctx, "SELECT current_setting('statement_timeout'), current_setting('application_name')").Scan(&timeout, &name); err != nil {
		t.Fatal(err)
	}
	if timeout != "0" || name != "watchtower-worker" {
		t.Errorf("worker session: statement_timeout=%s application_name=%s (a worker's statements must not be cut off)", timeout, name)
	}
}
