// Package migrate applies schema migrations as the database owner and maintains the restricted
// application role that the API (and later the workers) connect as.
package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver for goose
	"github.com/pressly/goose/v3"

	"github.com/watchtower-easm/watchtower/migrations"
)

// lockID is an arbitrary constant for the session advisory lock that serialises migrations.
const lockID int64 = 0x77617463687477 // "watchtw"

var (
	identRe    = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	passwordRe = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)
)

func provider(db *sql.DB) (*goose.Provider, error) {
	return goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
}

// Expected returns the highest migration version embedded in this binary.
func Expected() (int64, error) {
	entries, err := fs.ReadDir(migrations.FS, ".")
	if err != nil {
		return 0, err
	}
	var max int64
	for _, e := range entries {
		name := e.Name()
		i := strings.IndexByte(name, '_')
		if i <= 0 || !strings.HasSuffix(name, ".sql") {
			continue
		}
		v, err := strconv.ParseInt(name[:i], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("migration %q has no numeric version prefix", name)
		}
		if v > max {
			max = v
		}
	}
	if max == 0 {
		return 0, errors.New("no migrations embedded")
	}
	return max, nil
}

// Result reports what a migration run did.
type Result struct {
	Applied []int64
	Version int64
}

// Run applies pending migrations and (re)grants privileges to the application role.
// appPassword must be alphanumeric because PostgreSQL cannot bind a parameter in ALTER ROLE.
func Run(ctx context.Context, ownerDSN, appRole, appPassword string) (Result, error) {
	var res Result
	if !identRe.MatchString(appRole) {
		return res, errors.New("application role name must match [a-z_][a-z0-9_]*")
	}
	if !passwordRe.MatchString(appPassword) {
		return res, errors.New("application role password must be 16-128 alphanumeric characters")
	}
	db, err := sql.Open("pgx", ownerDSN)
	if err != nil {
		return res, errors.New("open database: invalid connection settings")
	}
	defer db.Close()
	db.SetMaxOpenConns(3)

	lockConn, err := db.Conn(ctx)
	if err != nil {
		return res, fmt.Errorf("connect: %w", err)
	}
	defer lockConn.Close()
	if _, err := lockConn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", lockID); err != nil {
		return res, fmt.Errorf("acquire migration lock: %w", err)
	}
	defer lockConn.ExecContext(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", lockID)

	p, err := provider(db)
	if err != nil {
		return res, fmt.Errorf("load migrations: %w", err)
	}
	applied, err := p.Up(ctx)
	for _, a := range applied {
		if a != nil && a.Source != nil && a.Error == nil {
			res.Applied = append(res.Applied, a.Source.Version)
		}
	}
	if err != nil {
		return res, fmt.Errorf("apply migrations: %w", err)
	}
	if res.Version, err = p.GetDBVersion(ctx); err != nil {
		return res, fmt.Errorf("read schema version: %w", err)
	}

	role := pgx.Identifier{appRole}.Sanitize()
	var dbName string
	if err := db.QueryRowContext(ctx, "SELECT current_database()").Scan(&dbName); err != nil {
		return res, err
	}
	stmts := []string{
		fmt.Sprintf(`DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '%s') THEN CREATE ROLE %s LOGIN; END IF; END $$`, appRole, role),
		fmt.Sprintf(`ALTER ROLE %s WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '%s'`, role, appPassword),
		fmt.Sprintf(`GRANT CONNECT ON DATABASE %s TO %s`, pgx.Identifier{dbName}.Sanitize(), role),
		fmt.Sprintf(`GRANT USAGE ON SCHEMA public TO %s`, role),
		fmt.Sprintf(`REVOKE CREATE ON SCHEMA public FROM %s`, role),
		fmt.Sprintf(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %s`, role),
		fmt.Sprintf(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO %s`, role),
		// Append-only audit trail and read-only reference/bookkeeping tables.
		fmt.Sprintf(`REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM %s`, role),
		fmt.Sprintf(`REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON roles, goose_db_version FROM %s`, role),
	}
	// Roles are cluster-wide while the advisory lock above is per database: when several databases
	// on one server migrate at the same moment, role statements can collide ("tuple concurrently
	// updated"). They are idempotent, so retry briefly.
	for _, s := range stmts {
		var err error
		for attempt := 0; attempt < 8; attempt++ {
			if _, err = db.ExecContext(ctx, s); err == nil || !retryable(err) {
				break
			}
			time.Sleep(time.Duration(50*(attempt+1)) * time.Millisecond)
		}
		if err != nil {
			return res, errors.New("configure application role: " + pgErrMessage(err))
		}
	}
	return res, nil
}

func retryable(err error) bool {
	type state interface{ SQLState() string }
	var st state
	if !errors.As(err, &st) {
		return false
	}
	switch st.SQLState() {
	case "XX000", "40001", "40P01":
		return true
	}
	return false
}

// pgErrMessage keeps the server's message but never the statement text (which holds a password).
func pgErrMessage(err error) string {
	type msg interface{ SQLState() string }
	var m msg
	if errors.As(err, &m) {
		return "database error " + m.SQLState()
	}
	return "database error"
}

// Current returns the schema version recorded in the database, readable by the application role.
func Current(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}) (int64, error) {
	var v int64
	err := q.QueryRow(ctx, "SELECT COALESCE(max(version_id), 0) FROM goose_db_version WHERE is_applied").Scan(&v)
	return v, err
}
