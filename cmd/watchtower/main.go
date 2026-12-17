// Command watchtower is the single Watchtower binary. Its role is chosen by subcommand.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // the runtime image has no time zone database

	"github.com/spf13/cobra"

	"github.com/watchtower-easm/watchtower/internal/api"
	"github.com/watchtower-easm/watchtower/internal/auth"
	"github.com/watchtower-easm/watchtower/internal/config"
	"github.com/watchtower-easm/watchtower/internal/hostmetrics"
	"github.com/watchtower-easm/watchtower/internal/migrate"
	"github.com/watchtower-easm/watchtower/internal/obs"
	"github.com/watchtower-easm/watchtower/internal/shots"
	"github.com/watchtower-easm/watchtower/internal/notify"
	"github.com/watchtower-easm/watchtower/internal/scheduler"
	"github.com/watchtower-easm/watchtower/internal/secretbox"
	"github.com/watchtower-easm/watchtower/internal/store"
	"github.com/watchtower-easm/watchtower/internal/store/db"
	"github.com/watchtower-easm/watchtower/internal/worker"
)

// Set at build time with -ldflags.
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	var configPath string
	root := &cobra.Command{
		Use:           "watchtower",
		Short:         "Watchtower — External Attack Surface Management",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVar(&configPath, "config", os.Getenv("WATCHTOWER_CONFIG"), "path to a YAML configuration file (optional)")

	root.AddCommand(
		&cobra.Command{Use: "version", Short: "Print version information", Run: func(*cobra.Command, []string) {
			fmt.Printf("watchtower %s (commit %s)\n", version, commit)
		}},
		&cobra.Command{Use: "server", Short: "Run the API server", RunE: func(cmd *cobra.Command, _ []string) error {
			return runServer(cmd.Context(), configPath)
		}},
		&cobra.Command{Use: "migrate", Short: "Apply database migrations and configure the application role", RunE: func(cmd *cobra.Command, _ []string) error {
			return runMigrate(cmd.Context(), configPath)
		}},
		&cobra.Command{Use: "healthcheck", Short: "Exit 0 if the local API server is ready", RunE: func(cmd *cobra.Command, _ []string) error {
			return runHealthcheck(cmd.Context(), configPath)
		}},
		&cobra.Command{Use: "worker", Short: "Run a discovery worker (scans and notification delivery)", RunE: func(cmd *cobra.Command, _ []string) error {
			return runWorker(cmd.Context(), configPath)
		}},
		initSecretsCmd(),
		screenshotAgentCmd(),
		devSinkCmd(),
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func runMigrate(ctx context.Context, configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	red := &obs.Redactor{}
	log := obs.NewLogger(os.Stdout, cfg.Log.Level, red)
	ownerPw, err := config.ReadSecret(cfg.Database.OwnerPassword, cfg.Database.OwnerPasswordFile)
	if err != nil {
		return err
	}
	appPw, err := config.ReadSecret(cfg.Database.Password, cfg.Database.PasswordFile)
	if err != nil {
		return err
	}
	red.Add(ownerPw)
	red.Add(appPw)
	res, err := migrate.Run(ctx, store.DSN(cfg.Database, cfg.Database.OwnerUser, ownerPw), cfg.Database.User, appPw)
	if err != nil {
		return err
	}
	log.Info("migrations complete", "applied", res.Applied, "schema_version", res.Version, "application_role", cfg.Database.User)
	return nil
}

func runHealthcheck(ctx context.Context, configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(cfg.Server.Listen)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/readyz", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready: HTTP %d", resp.StatusCode)
	}
	return nil
}

func runServer(ctx context.Context, configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	red := &obs.Redactor{}
	log := obs.NewLogger(os.Stdout, cfg.Log.Level, red)
	slog.SetDefault(log)

	appPw, err := config.ReadSecret(cfg.Database.Password, cfg.Database.PasswordFile)
	if err != nil {
		return err
	}
	red.Add(appPw)
	pool, err := store.Open(ctx, store.DSN(cfg.Database, cfg.Database.User, appPw), cfg.Database, 60*time.Second, store.APISession)
	if err != nil {
		return err
	}
	defer pool.Close()

	expected, err := migrate.Expected()
	if err != nil {
		return err
	}
	hasher, err := auth.NewHasher(auth.Params{MemoryKiB: cfg.Auth.Argon2MemoryKiB, Iterations: cfg.Auth.Argon2Iterations,
		Parallelism: cfg.Auth.Argon2Parallelism}, cfg.Auth.MaxConcurrentHashes)
	if err != nil {
		return err
	}
	box, err := secretbox.Load(cfg.Secrets.MasterKeyFile)
	if err != nil {
		return err
	}
	if box == nil {
		log.Warn("no master key configured: API keys and notification secrets cannot be stored")
	}
	sched := &scheduler.Scheduler{Pool: pool, Log: log, Interval: cfg.Scheduler.Interval, ScanTimeout: cfg.Worker.ScanTimeout,
		MaxAttempts: int32(cfg.Worker.ScanMaxAttempts)}
	metrics := obs.NewMetrics(version, pool)
	setupToken := func() (string, error) { return config.ReadSecret("", cfg.Auth.SetupTokenFile) }
	// Processor, memory, storage and disk activity of this machine, for the overview.
	host := &hostmetrics.Sampler{}
	srv, err := api.New(api.Options{Config: cfg, Logger: log, Pool: pool, Hasher: hasher, Metrics: metrics,
		Build: api.BuildInfo{Version: version, Commit: commit}, ExpectedVersion: expected, SetupToken: setupToken,
		Box: box, Scheduler: sched, Host: host})
	if err != nil {
		return err
	}

	if n, err := db.New(pool).CountUsers(ctx); err == nil && n == 0 {
		if tok, err := setupToken(); err == nil && tok != "" {
			// Deliberately logged: the token is single-purpose and useless once an administrator exists.
			log.Warn("first-run setup required: open the web interface and enter this one-time setup code",
				"one_time_setup_code", tok)
		} else {
			log.Error("first-run setup required but no setup token is available", "setup_token_file", cfg.Auth.SetupTokenFile)
		}
	}

	httpSrv := &http.Server{Addr: cfg.Server.Listen, Handler: srv.Handler(), ReadTimeout: cfg.Server.ReadTimeout,
		ReadHeaderTimeout: 5 * time.Second, WriteTimeout: cfg.Server.WriteTimeout, IdleTimeout: cfg.Server.IdleTimeout,
		MaxHeaderBytes: 32 << 10, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
	servers := []*http.Server{httpSrv}
	if cfg.Server.MetricsListen != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", metrics.Handler())
		servers = append(servers, &http.Server{Addr: cfg.Server.MetricsListen, Handler: mux, ReadHeaderTimeout: 5 * time.Second,
			ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)})
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go srv.Maintain(runCtx)
	go host.Run(runCtx)
	if cfg.Scheduler.Enabled {
		go sched.Run(runCtx)
	}

	errCh := make(chan error, len(servers))
	for _, s := range servers {
		go func(s *http.Server) {
			if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("listen %s: %w", s.Addr, err)
			}
		}(s)
	}
	log.Info("watchtower api started", "version", version, "listen", cfg.Server.Listen, "metrics_listen", cfg.Server.MetricsListen,
		"schema_version", expected, "db_max_conns", cfg.Database.MaxConns)

	select {
	case <-ctx.Done():
		log.Info("shutdown requested")
	case err := <-errCh:
		log.Error("server failed", "error", err.Error())
		cancel()
		return err
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer cancelShutdown()
	for _, s := range servers {
		if err := s.Shutdown(shutdownCtx); err != nil {
			log.Warn("graceful shutdown incomplete", "addr", s.Addr, "error", err.Error())
		}
	}
	log.Info("watchtower api stopped")
	return nil
}

func runWorker(ctx context.Context, configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	red := &obs.Redactor{}
	log := obs.NewLogger(os.Stdout, cfg.Log.Level, red)
	slog.SetDefault(log)
	appPw, err := config.ReadSecret(cfg.Database.Password, cfg.Database.PasswordFile)
	if err != nil {
		return err
	}
	red.Add(appPw)
	pool, err := store.Open(ctx, store.DSN(cfg.Database, cfg.Database.User, appPw), cfg.Database, 90*time.Second, store.WorkerSession)
	if err != nil {
		return err
	}
	defer pool.Close()
	box, err := secretbox.Load(cfg.Secrets.MasterKeyFile)
	if err != nil {
		return err
	}
	if box == nil {
		log.Warn("no master key configured: stored API keys and notification secrets cannot be used by this worker")
	}
	w, err := worker.New(cfg, pool, box, log, version)
	if err != nil {
		return err
	}
	return w.Run(ctx)
}

// initSecretsCmd creates missing first-run secrets. Existing files are never overwritten.
// screenshotAgentCmd runs the screenshot service: a headless browser behind a proxy that only lets it
// reach permitted addresses. It needs no database and no secrets, and runs in its own container.
func screenshotAgentCmd() *cobra.Command {
	return &cobra.Command{Use: "screenshot-agent", Short: "Run the screenshot service (headless browser)", RunE: func(cmd *cobra.Command, _ []string) error {
		log := obs.NewLogger(os.Stdout, os.Getenv("WATCHTOWER_LOG_LEVEL"), &obs.Redactor{})
		listen := os.Getenv("WATCHTOWER_SCREENSHOT_LISTEN")
		if listen == "" {
			listen = ":8090"
		}
		chrome := os.Getenv("WATCHTOWER_SCREENSHOT_BROWSER")
		if chrome == "" {
			chrome = "/usr/bin/chromium"
		}
		allow, err := notify.ParseAllow(os.Getenv("WATCHTOWER_SCREENSHOT_ALLOW_CIDRS"))
		if err != nil {
			return fmt.Errorf("WATCHTOWER_SCREENSHOT_ALLOW_CIDRS: %w", err)
		}
		// The same rule as for notifications: public addresses only, plus networks an administrator listed.
		policy := &notify.Policy{Allow: allow}
		agent := &shots.Agent{Chrome: chrome, Permit: policy.Permitted, Slots: 2}
		if err := agent.Start(); err != nil {
			return err
		}
		defer agent.Close()
		srv := &http.Server{Addr: listen, Handler: agent.Handler(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			<-cmd.Context().Done()
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(sctx)
		}()
		log.Info("screenshot service started", "listen", listen, "browser", chrome, "allowed_internal_networks", len(allow))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}}
}

func initSecretsCmd() *cobra.Command {
	var dir string
	cmd := &cobra.Command{Use: "init-secrets", Short: "Generate missing first-run secrets (never overwrites)", RunE: func(*cobra.Command, []string) error {
		log := obs.NewLogger(os.Stdout, "info", nil)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		// db_owner_password is read by the PostgreSQL container, which runs under a different UID.
		for name, mode := range map[string]os.FileMode{"db_owner_password": 0o444, "db_app_password": 0o400, "setup_token": 0o400, "master_key": 0o400} {
			path := filepath.Join(dir, name)
			if _, err := os.Stat(path); err == nil {
				log.Info("secret already present, left unchanged", "name", name)
				continue
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			n := 24
			if name == "master_key" {
				n = 32 // AES-256 key, hex encoded
			}
			val, err := auth.RandomHex(n)
			if err != nil {
				return err
			}
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return err
			}
			if _, err := f.WriteString(val + "\n"); err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			if err := os.Chmod(path, mode); err != nil {
				return err
			}
			log.Info("secret generated", "name", name)
		}
		return nil
	}}
	cmd.Flags().StringVar(&dir, "dir", "/var/lib/watchtower/secrets", "directory holding secret files")
	return cmd
}

// devSinkCmd is a test aid, not a product feature: an HTTP endpoint that records what it receives,
// used by scripts/e2e.sh as the notification destination in the closed lab. Hidden from help.
func devSinkCmd() *cobra.Command {
	var listen string
	cmd := &cobra.Command{Use: "devsink", Hidden: true, Short: "Record incoming HTTP requests (test lab only)", RunE: func(cmd *cobra.Command, _ []string) error {
		var mu sync.Mutex
		var seen []map[string]string
		// A stand-in for the Telegram Bot API's update feed: tests queue updates with
		// POST /__telegram/update and the worker reads them with getUpdates, as it would from Telegram.
		var updates []map[string]any
		nextUpdate := int64(1000)
		mux := http.NewServeMux()
		mux.HandleFunc("POST /__telegram/update", func(w http.ResponseWriter, r *http.Request) {
			var u map[string]any
			if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&u); err != nil {
				http.Error(w, "bad JSON", http.StatusBadRequest)
				return
			}
			mu.Lock()
			u["update_id"] = nextUpdate
			nextUpdate++
			updates = append(updates, u)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"ok":true}`))
		})
		mux.HandleFunc("GET /__requests", func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(seen)
		})
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasSuffix(r.URL.Path, "/getMe"):
				_, _ = w.Write([]byte(`{"ok":true,"result":{"id":1,"is_bot":true,"username":"watchtower_lab_bot"}}`))
				return
			case strings.HasSuffix(r.URL.Path, "/getUpdates"):
				// Polled every few seconds: not recorded, or it would push real messages out of the list.
				var in struct {
					Offset int64 `json:"offset"`
				}
				_ = json.Unmarshal(body, &in)
				mu.Lock()
				out := []map[string]any{}
				for _, u := range updates {
					if u["update_id"].(int64) >= in.Offset {
						out = append(out, u)
					}
				}
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": out})
				return
			case strings.HasSuffix(r.URL.Path, "/sendMessage") && strings.Contains(string(body), `"chat_id":"403403"`):
				// A chat that blocked the bot.
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`))
				return
			}
			mu.Lock()
			seen = append(seen, map[string]string{"method": r.Method, "path": r.URL.Path, "body": string(body)})
			if len(seen) > 200 {
				seen = seen[len(seen)-200:]
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		})
		srv := &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() { <-cmd.Context().Done(); _ = srv.Close() }()
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}}
	cmd.Flags().StringVar(&listen, "listen", ":9000", "listen address")
	return cmd
}
