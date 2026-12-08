// Package testdb creates an isolated, migrated PostgreSQL database for an integration test.
package testdb

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/watchtower-easm/watchtower/internal/migrate"
)

// AppPassword is the application role's password in test databases.
const AppPassword = "apppassword0123456789"

// New returns a pool connected as the restricted application role to a fresh database.
// The test is skipped when WATCHTOWER_TEST_DATABASE_URL is not set.
func New(t *testing.T) *pgxpool.Pool {
	t.Helper()
	base := os.Getenv("WATCHTOWER_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("WATCHTOWER_TEST_DATABASE_URL not set; run scripts/dev.sh gotest")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	name := fmt.Sprintf("wt_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	u, _ := url.Parse(base)
	u.Path = "/" + name
	if _, err := migrate.Run(ctx, u.String(), "watchtower_app", AppPassword); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	u.User = url.UserPassword("watchtower_app", AppPassword)
	pool, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		admin.Close(ctx)
	})
	return pool
}
