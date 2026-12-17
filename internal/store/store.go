// Package store opens the PostgreSQL connection pool. Generated queries live in store/db.
package store

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/watchtower-easm/watchtower/internal/config"
)

// DSN builds a connection URL. The password is URL-escaped and never logged.
func DSN(c config.Database, user, password string) string {
	u := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(user, password),
		Host:   net.JoinHostPort(c.Host, strconv.Itoa(c.Port)),
		Path:   "/" + c.Name,
	}
	q := url.Values{}
	q.Set("sslmode", c.SSLMode)
	q.Set("connect_timeout", strconv.Itoa(int(c.ConnectTimeout/time.Second)))
	u.RawQuery = q.Encode()
	return u.String()
}

// APISession are the session settings of the API server's connections. The API has a small pool and
// answers people: a statement that runs for most of a minute (a deep page of a large list, a wide
// search) would hold a connection long after its request was given up, and ten of them would leave
// none for signing in or for the readiness check. So a statement is ended by the database after 25
// seconds, a little before the server's own write timeout, and a transaction left open is ended too.
var APISession = map[string]string{
	"application_name":                    "watchtower-api",
	"statement_timeout":                   "25000",
	"idle_in_transaction_session_timeout": "60000",
}

// WorkerSession are the session settings of a worker's connections. A worker's statements are
// allowed to take their time (restoring the state before a scan of a large project is one
// statement per table), but a transaction that is left open for minutes is a fault.
var WorkerSession = map[string]string{
	"application_name":                    "watchtower-worker",
	"idle_in_transaction_session_timeout": "300000",
}

// Open creates a bounded pool and waits (up to wait) for the database to accept connections.
// session holds PostgreSQL settings for every connection of the pool (APISession, WorkerSession).
func Open(ctx context.Context, dsn string, c config.Database, wait time.Duration, session map[string]string) (*pgxpool.Pool, error) {
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse database configuration: invalid connection settings")
	}
	pc.MaxConns = c.MaxConns
	pc.MinConns = c.MinConns
	pc.MaxConnLifetime = c.ConnMaxLifetime
	pc.MaxConnIdleTime = 5 * time.Minute
	pc.HealthCheckPeriod = 30 * time.Second
	pc.ConnConfig.RuntimeParams["application_name"] = "watchtower"
	pc.ConnConfig.RuntimeParams["timezone"] = "UTC"
	for k, v := range session {
		pc.ConnConfig.RuntimeParams[k] = v
	}
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("create database pool: %w", err)
	}
	deadline := time.Now().Add(wait)
	for {
		pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err = pool.Ping(pctx)
		cancel()
		if err == nil {
			return pool, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			pool.Close()
			return nil, fmt.Errorf("database not reachable: %w", err)
		}
		time.Sleep(time.Second)
	}
}
