// Package config loads Watchtower configuration from built-in defaults, an optional YAML file and
// WATCHTOWER_* environment variables (in that order of precedence, lowest first).
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

type Config struct {
	Server    Server    `koanf:"server"`
	Database  Database  `koanf:"database"`
	Auth      Auth      `koanf:"auth"`
	Log       Log       `koanf:"log"`
	Secrets   Secrets   `koanf:"secrets"`
	Scheduler Scheduler `koanf:"scheduler"`
	Worker    Worker    `koanf:"worker"`
	Notify    Notify    `koanf:"notify"`
}

type Secrets struct {
	// MasterKeyFile holds the hex-encoded key that protects stored credentials.
	MasterKeyFile string `koanf:"master_key_file"`
}

type Scheduler struct {
	Enabled  bool          `koanf:"enabled"`
	Interval time.Duration `koanf:"interval"`
}

type Worker struct {
	// MaxConcurrentScans is the number of scans one worker process runs at once; 0 derives it
	// from the container's CPU quota and memory limit.
	MaxConcurrentScans     int           `koanf:"max_concurrent_scans"`
	ClusterMaxRunningScans int           `koanf:"cluster_max_running_scans"`
	MaxToolsPerScan        int           `koanf:"max_tools_per_scan"`
	MaxHostsPerScan        int           `koanf:"max_hosts_per_scan"`
	ScanTimeout            time.Duration `koanf:"scan_timeout"`
	ToolTimeout            time.Duration `koanf:"tool_timeout"`
	ScanMaxAttempts        int           `koanf:"scan_max_attempts"`
	LeaseDuration          time.Duration `koanf:"lease_duration"`
	HeartbeatInterval      time.Duration `koanf:"heartbeat_interval"`
	PollInterval           time.Duration `koanf:"poll_interval"`
	ShutdownTimeout        time.Duration `koanf:"shutdown_timeout"`
	BinDir                 string        `koanf:"bin_dir"`
	// CrtshURL is where the built-in crt.sh tool sends its queries.
	CrtshURL               string        `koanf:"crtsh_url"`
	// SubdomainCenterURL is where the built-in Subdomain Center tool sends its queries.
	SubdomainCenterURL     string        `koanf:"subdomaincenter_url"`
	// WaybackURL is where the built-in Wayback Machine tool sends its queries.
	WaybackURL             string        `koanf:"wayback_url"`
	// ScreenshotURL is the address of the screenshot service; empty: no screenshots.
	ScreenshotURL          string        `koanf:"screenshot_url"`
	// AllowInternalProbe permits HTTP probing and port scanning of hostnames that resolve to
	// private, loopback or link-local addresses. Off by default: an external-attack-surface tool
	// must not be usable to scan the network it runs in.
	AllowInternalProbe bool `koanf:"allow_internal_probe"`
	// ToolDataDir is a persistent, writable directory for data tools keep between scans (the
	// Nuclei templates). Empty disables tools that need it.
	ToolDataDir string `koanf:"tool_data_dir"`
}

type Notify struct {
	// AllowCIDRs lists internal networks that notification destinations may live on.
	AllowCIDRs      string        `koanf:"allow_cidrs"`
	AllowHTTP       bool          `koanf:"allow_http"`
	TelegramAPIBase string        `koanf:"telegram_api_base"`
	Timeout         time.Duration `koanf:"timeout"`
}

type Server struct {
	Listen          string        `koanf:"listen"`
	MetricsListen   string        `koanf:"metrics_listen"`
	PublicURL       string        `koanf:"public_url"`
	TrustedProxies  string        `koanf:"trusted_proxies"`
	ReadTimeout     time.Duration `koanf:"read_timeout"`
	WriteTimeout    time.Duration `koanf:"write_timeout"`
	IdleTimeout     time.Duration `koanf:"idle_timeout"`
	ShutdownTimeout time.Duration `koanf:"shutdown_timeout"`
	MaxBodyBytes    int64         `koanf:"max_body_bytes"`
	RateLimitRPS    float64       `koanf:"rate_limit_rps"`
	RateLimitBurst  int           `koanf:"rate_limit_burst"`
}

type Database struct {
	Host              string        `koanf:"host"`
	Port              int           `koanf:"port"`
	Name              string        `koanf:"name"`
	SSLMode           string        `koanf:"sslmode"`
	User              string        `koanf:"user"`
	Password          string        `koanf:"password"`
	PasswordFile      string        `koanf:"password_file"`
	OwnerUser         string        `koanf:"owner_user"`
	OwnerPassword     string        `koanf:"owner_password"`
	OwnerPasswordFile string        `koanf:"owner_password_file"`
	MaxConns          int32         `koanf:"max_conns"`
	MinConns          int32         `koanf:"min_conns"`
	ConnMaxLifetime   time.Duration `koanf:"conn_max_lifetime"`
	ConnectTimeout    time.Duration `koanf:"connect_timeout"`
}

type Auth struct {
	SetupTokenFile         string        `koanf:"setup_token_file"`
	CookieName             string        `koanf:"cookie_name"`
	SessionIdleTimeout     time.Duration `koanf:"session_idle_timeout"`
	SessionAbsoluteTimeout time.Duration `koanf:"session_absolute_timeout"`
	PasswordMinLength      int           `koanf:"password_min_length"`
	Argon2MemoryKiB        uint32        `koanf:"argon2_memory_kib"`
	Argon2Iterations       uint32        `koanf:"argon2_iterations"`
	Argon2Parallelism      uint8         `koanf:"argon2_parallelism"`
	MaxConcurrentHashes    int           `koanf:"max_concurrent_hashes"`
	AuthRatePerMinute      float64       `koanf:"auth_rate_per_minute"`
	LockoutThreshold       int           `koanf:"lockout_threshold"`
	LockoutBase            time.Duration `koanf:"lockout_base"`
	LockoutMax             time.Duration `koanf:"lockout_max"`
	MaxAPITokensPerUser    int           `koanf:"max_api_tokens_per_user"`
}

type Log struct {
	Level string `koanf:"level"`
}

// Defaults are deliberately conservative so the stack runs on a small host. Every value can be
// overridden by file or by WATCHTOWER_<SECTION>_<KEY> (dots become underscores, upper case).
var defaults = map[string]any{
	"server.listen":           ":8080",
	"server.metrics_listen":   ":9090",
	"server.public_url":       "",
	"server.trusted_proxies":  "",
	"server.read_timeout":     "15s",
	"server.write_timeout":    "30s",
	"server.idle_timeout":     "60s",
	"server.shutdown_timeout": "20s",
	"server.max_body_bytes":   1 << 20,
	"server.rate_limit_rps":   20.0,
	"server.rate_limit_burst": 60,

	"database.host":                "postgres",
	"database.port":                5432,
	"database.name":                "watchtower",
	"database.sslmode":             "prefer",
	"database.user":                "watchtower_app",
	"database.password":            "",
	"database.password_file":       "",
	"database.owner_user":          "watchtower_owner",
	"database.owner_password":      "",
	"database.owner_password_file": "",
	"database.max_conns":           10,
	"database.min_conns":           1,
	"database.conn_max_lifetime":   "30m",
	"database.connect_timeout":     "5s",

	"auth.setup_token_file":         "",
	"auth.cookie_name":              "wt_session",
	"auth.session_idle_timeout":     "12h",
	"auth.session_absolute_timeout": "168h",
	"auth.password_min_length":      12,
	"auth.argon2_memory_kib":        19456,
	"auth.argon2_iterations":        2,
	"auth.argon2_parallelism":       1,
	"auth.max_concurrent_hashes":    2,
	"auth.auth_rate_per_minute":     20.0,
	"auth.lockout_threshold":        5,
	"auth.lockout_base":             "30s",
	"auth.lockout_max":              "15m",
	"auth.max_api_tokens_per_user":  20,

	"log.level": "info",

	"secrets.master_key_file": "",

	"scheduler.enabled":  true,
	"scheduler.interval": "15s",

	"worker.max_concurrent_scans":      0,
	"worker.cluster_max_running_scans": 4,
	"worker.max_tools_per_scan":        2,
	"worker.max_hosts_per_scan":        20000,
	"worker.scan_timeout":              "2h30m",
	"worker.tool_timeout":              "15m",
	"worker.scan_max_attempts":         2,
	"worker.lease_duration":            "60s",
	"worker.heartbeat_interval":        "15s",
	"worker.poll_interval":             "3s",
	"worker.shutdown_timeout":          "30s",
	"worker.bin_dir":                   "/usr/local/bin",
	"worker.crtsh_url":                 "https://crt.sh",
	"worker.subdomaincenter_url":       "https://api.subdomain.center",
	"worker.wayback_url":               "https://web.archive.org",
	"worker.screenshot_url":            "",
	"worker.allow_internal_probe":      false,
	"worker.tool_data_dir":             "/var/lib/watchtower/tools",

	"notify.allow_cidrs":       "",
	"notify.allow_http":        false,
	"notify.telegram_api_base": "https://api.telegram.org",
	"notify.timeout":           "10s",
}

// EnvName returns the environment variable that overrides a configuration key.
func EnvName(key string) string {
	return "WATCHTOWER_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
}

// Keys lists every configuration key, sorted.
func Keys() []string {
	keys := make([]string, 0, len(defaults))
	for k := range defaults {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Load reads configuration. path may be empty.
func Load(path string) (Config, error) {
	var c Config
	k := koanf.New(".")
	if err := k.Load(confmap.Provider(defaults, "."), nil); err != nil {
		return c, fmt.Errorf("load defaults: %w", err)
	}
	if path != "" {
		if err := k.Load(file.Provider(path), yaml.Parser()); err != nil {
			return c, fmt.Errorf("load config file %s: %w", path, err)
		}
		for _, key := range k.Keys() {
			if _, ok := defaults[key]; !ok {
				return c, fmt.Errorf("unknown configuration key %q in %s", key, path)
			}
		}
	}
	for key := range defaults {
		if v, ok := os.LookupEnv(EnvName(key)); ok {
			if err := k.Set(key, v); err != nil {
				return c, fmt.Errorf("apply %s: %w", EnvName(key), err)
			}
		}
	}
	if err := k.Unmarshal("", &c); err != nil {
		return c, fmt.Errorf("decode configuration: %w", err)
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if c.Server.Listen == "" {
		bad("server.listen must not be empty")
	}
	if c.Server.PublicURL != "" {
		u, err := url.Parse(c.Server.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			bad("server.public_url must be an http(s) URL")
		}
	}
	if _, err := c.Server.TrustedProxyPrefixes(); err != nil {
		bad("server.trusted_proxies: %v", err)
	}
	if c.Server.MaxBodyBytes < 1024 {
		bad("server.max_body_bytes must be at least 1024")
	}
	if c.Server.RateLimitRPS <= 0 || c.Server.RateLimitBurst < 1 {
		bad("server.rate_limit_rps and rate_limit_burst must be positive")
	}
	if c.Database.MaxConns < 2 {
		bad("database.max_conns must be at least 2")
	}
	if c.Database.MinConns < 0 || c.Database.MinConns > c.Database.MaxConns {
		bad("database.min_conns must be between 0 and max_conns")
	}
	if c.Database.Host == "" || c.Database.Name == "" || c.Database.User == "" {
		bad("database.host, database.name and database.user are required")
	}
	if c.Auth.PasswordMinLength < 8 {
		bad("auth.password_min_length must be at least 8")
	}
	if c.Auth.Argon2MemoryKiB < 8*1024 || c.Auth.Argon2MemoryKiB > 1024*1024 {
		bad("auth.argon2_memory_kib must be between 8192 and 1048576")
	}
	// The upper limits are the ones the password check accepts: a hash made with more would be
	// refused at every sign-in.
	if c.Auth.Argon2Iterations < 1 || c.Auth.Argon2Iterations > 16 || c.Auth.Argon2Parallelism < 1 || c.Auth.Argon2Parallelism > 255 {
		bad("auth.argon2_iterations must be between 1 and 16 and auth.argon2_parallelism between 1 and 255")
	}
	if c.Auth.AuthRatePerMinute < 1 {
		bad("auth.auth_rate_per_minute must be at least 1 (0 would refuse every sign-in)")
	}
	if c.Auth.MaxAPITokensPerUser < 0 {
		bad("auth.max_api_tokens_per_user must not be negative")
	}
	if c.Auth.MaxConcurrentHashes < 1 {
		bad("auth.max_concurrent_hashes must be at least 1")
	}
	if c.Auth.SessionIdleTimeout < time.Minute || c.Auth.SessionAbsoluteTimeout < c.Auth.SessionIdleTimeout {
		bad("auth session timeouts are invalid (idle >= 1m, absolute >= idle)")
	}
	if c.Auth.LockoutThreshold < 1 || c.Auth.LockoutBase <= 0 || c.Auth.LockoutMax < c.Auth.LockoutBase {
		bad("auth lockout settings are invalid")
	}
	if c.Auth.CookieName == "" {
		bad("auth.cookie_name must not be empty")
	}
	if c.Scheduler.Interval < time.Second {
		bad("scheduler.interval must be at least 1s")
	}
	w := c.Worker
	if w.MaxConcurrentScans < 0 || w.ClusterMaxRunningScans < 1 || w.MaxToolsPerScan < 1 || w.MaxHostsPerScan < 1 || w.ScanMaxAttempts < 1 {
		bad("worker concurrency limits must be positive (max_concurrent_scans may be 0 for automatic)")
	}
	if w.ScanTimeout < time.Minute || w.ToolTimeout < 10*time.Second {
		bad("worker.scan_timeout must be at least 1m and worker.tool_timeout at least 10s")
	}
	if w.LeaseDuration < 15*time.Second || w.HeartbeatInterval < time.Second || w.PollInterval < 500*time.Millisecond || w.ShutdownTimeout < time.Second {
		bad("worker timing settings are too small")
	}
	if u, err := url.Parse(c.Notify.TelegramAPIBase); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		bad("notify.telegram_api_base must be an http(s) URL")
	}
	if c.Notify.Timeout < time.Second {
		bad("notify.timeout must be at least 1s")
	}
	for _, part := range strings.Split(c.Notify.AllowCIDRs, ",") {
		if part = strings.TrimSpace(part); part != "" {
			if _, err := netip.ParsePrefix(part); err != nil {
				bad("notify.allow_cidrs: %q is not a CIDR", part)
			}
		}
	}
	switch strings.ToLower(c.Log.Level) {
	case "debug", "info", "warn", "error":
	default:
		bad("log.level must be debug, info, warn or error")
	}
	return errors.Join(errs...)
}

// TrustedProxyPrefixes parses the comma-separated CIDR list of reverse proxies whose
// X-Real-IP header is honoured.
func (s Server) TrustedProxyPrefixes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s.TrustedProxies, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("%q is not a CIDR", part)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// ReadSecret returns value if set, otherwise the trimmed content of file.
func ReadSecret(value, file string) (string, error) {
	if value != "" {
		return value, nil
	}
	if file == "" {
		return "", nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("read secret file: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}
