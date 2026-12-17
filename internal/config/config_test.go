package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultsAreValid(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
	if c.Server.Listen != ":8080" || c.Auth.SessionIdleTimeout != 12*time.Hour || c.Database.MaxConns != 10 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestPrecedenceFileThenEnv(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte("server:\n  listen: \":9000\"\ndatabase:\n  max_conns: 4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WATCHTOWER_DATABASE_MAX_CONNS", "7")
	t.Setenv("WATCHTOWER_AUTH_SESSION_IDLE_TIMEOUT", "30m")
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Listen != ":9000" {
		t.Errorf("file value not applied: %q", c.Server.Listen)
	}
	if c.Database.MaxConns != 7 {
		t.Errorf("env must override file: %d", c.Database.MaxConns)
	}
	if c.Auth.SessionIdleTimeout != 30*time.Minute {
		t.Errorf("duration from env: %v", c.Auth.SessionIdleTimeout)
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte("server:\n  listn: \":9000\"\n"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for unknown key")
	}
}

func TestInvalidValuesRejected(t *testing.T) {
	for env, val := range map[string]string{
		"WATCHTOWER_DATABASE_MAX_CONNS":       "1",
		"WATCHTOWER_SERVER_PUBLIC_URL":        "ftp://x",
		"WATCHTOWER_SERVER_TRUSTED_PROXIES":   "not-a-cidr",
		"WATCHTOWER_AUTH_PASSWORD_MIN_LENGTH": "4",
		"WATCHTOWER_LOG_LEVEL":                "loud",
		// More iterations than the password check accepts would make every sign-in fail.
		"WATCHTOWER_AUTH_ARGON2_ITERATIONS": "20",
		// Zero would refuse every sign-in and the first-run setup.
		"WATCHTOWER_AUTH_AUTH_RATE_PER_MINUTE": "0",
	} {
		t.Run(env, func(t *testing.T) {
			t.Setenv(env, val)
			if _, err := Load(""); err == nil {
				t.Fatalf("%s=%s should be rejected", env, val)
			}
		})
	}
}

func TestReadSecret(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s")
	os.WriteFile(p, []byte("  abc123\n"), 0o600)
	if v, _ := ReadSecret("", p); v != "abc123" {
		t.Fatalf("got %q", v)
	}
	if v, _ := ReadSecret("direct", p); v != "direct" {
		t.Fatalf("got %q", v)
	}
	if _, err := ReadSecret("", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing file must error")
	}
}
