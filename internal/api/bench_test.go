//go:build bench

package api_test

// A repeatable performance measurement of the API on synthetic data. It is not part of the normal
// test run: start it with scripts/bench.sh, which gives the throwaway PostgreSQL more memory and
// loads pg_stat_statements so that queries and database time can be counted per request.
//
// For every size in WATCHTOWER_BENCH_SIZES (hosts; default "1000,10000") it creates a fresh
// database, fills it with hosts, their profiles, DNS records, sources, observations, events,
// findings, scans and deliveries, and then calls the list and summary endpoints the web interface
// uses, one after the other, measuring each. The result is printed and, when WATCHTOWER_BENCH_OUT
// is set, appended to that file as Markdown tables.

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/watchtower-easm/watchtower/internal/scansnap"
)

const benchProjects = 5

// seed fills the database for n hosts. Every statement is set-based, so 100,000 hosts take seconds.
var benchSeed = []string{
	`INSERT INTO projects (id, name, slug, tags, timezone, max_intrusiveness, inactive_after_misses, baseline_done, last_scan_at)
	 SELECT uuidv7(), 'Project ' || g, 'p' || g, '{}', 'UTC', 3, 3, true, now() FROM generate_series(1, 5) g`,
	`INSERT INTO targets (id, project_id, type, value, include_subdomains)
	 SELECT uuidv7(), id, 'root_domain', slug || '.example', true FROM projects`,
	`INSERT INTO scans (id, project_id, trigger, state, is_baseline, attempt, created_at, started_at, finished_at, stats)
	 SELECT uuidv7(), p.id, 'schedule', CASE WHEN g % 9 = 0 THEN 'PARTIALLY_COMPLETED' ELSE 'COMPLETED' END, g = 1, 1,
	        now() - (41 - g) * interval '6 hours', now() - (41 - g) * interval '6 hours', now() - (41 - g) * interval '6 hours' + interval '20 minutes',
	        '{"events": {"ASSET_DISCOVERED": 3}, "warnings": []}'::jsonb
	 FROM projects p, generate_series(1, 40) g`,
	`INSERT INTO tool_executions (id, scan_id, seq, module_id, tool_id, input, state, started_at, finished_at, findings, detail)
	 SELECT uuidv7(), s.id, g, 'subdomain-enum', (ARRAY['subfinder','crtsh','dnsx','naabu','httpx','nuclei','alterx','amass'])[1 + g % 8], 'step ' || g,
	        CASE WHEN g = 7 AND s.state <> 'COMPLETED' THEN 'FAILED' ELSE 'COMPLETED' END, s.started_at, s.finished_at, g * 3, 'detail text of step ' || g
	 FROM scans s, generate_series(1, 20) g`,
	// hosts
	`INSERT INTO assets (id, project_id, type, value, root_domain, status, verification, scope_status, first_seen_at, last_seen_at, last_verified_at, attributes)
	 SELECT uuidv7(), p.id, 'subdomain', 'host-' || g || '.' || p.slug || '.example', p.slug || '.example',
	        CASE WHEN g % 20 = 0 THEN 'inactive' ELSE 'active' END, CASE WHEN g % 7 = 0 THEN 'unverified' ELSE 'verified' END,
	        CASE WHEN g % 50 = 0 THEN 'out_of_scope' ELSE 'in_scope' END,
	        now() - (g % 90) * interval '1 day', now(), now(), '{}'::jsonb
	 FROM generate_series(1, $1) g JOIN (SELECT id, slug, row_number() OVER (ORDER BY slug) AS k FROM projects) p ON p.k = 1 + g % 5`,
	// one address and two DNS records per two hosts
	`INSERT INTO assets (id, project_id, type, value, root_domain, status, verification, scope_status, attributes)
	 SELECT uuidv7(), a.project_id, 'dns_record', a.value || ' A 203.0.' || (r.n % 250) || '.' || (r.n % 199), a.root_domain, 'active', 'verified', 'in_scope',
	        jsonb_build_object('host', a.value, 'type', 'A', 'data', '203.0.' || (r.n % 250) || '.' || (r.n % 199))
	 FROM (SELECT a.*, row_number() OVER () AS n FROM assets a WHERE a.type = 'subdomain') a JOIN LATERAL (SELECT a.n) r ON true WHERE a.n % 2 = 0`,
	`INSERT INTO assets (id, project_id, type, value, root_domain, status, verification, scope_status, attributes)
	 SELECT uuidv7(), a.project_id, 'dns_record', a.value || ' TXT v=spf1 include:_spf.example -all', a.root_domain, 'active', 'verified', 'in_scope',
	        jsonb_build_object('host', a.value, 'type', 'TXT', 'data', 'v=spf1 include:_spf.example -all')
	 FROM (SELECT a.*, row_number() OVER () AS n FROM assets a WHERE a.type = 'subdomain') a WHERE a.n % 4 = 0`,
	`INSERT INTO host_profiles (asset_id, project_id, ips, cdn_checked, cdn_name, http_checked_at, http_up, http_status, http_url, http_title, http_server,
	                            http_endpoints, ports_checked_at, ports, tech, services)
	 SELECT a.id, a.project_id, ARRAY['203.0.' || (a.n % 250) || '.' || (a.n % 199)], true, CASE WHEN a.n % 10 = 0 THEN 'cloudflare' ELSE '' END, now(),
	        a.n % 4 <> 0, (ARRAY[NULL, 200, 301, 403])[1 + a.n % 4]::int, 'https://' || a.value, 'Title of ' || a.value, 'nginx/1.30.6',
	        jsonb_build_array(jsonb_build_object('url', 'https://' || a.value, 'status', 200, 'title', 'Title of ' || a.value, 'server', 'nginx', 'tech', jsonb_build_array('Nginx:1.30.6'))),
	        now(), (ARRAY['{80,443}', '{443}', '{22,80,443,8080}', '{}', '{80,443,5432}'])[1 + a.n % 5]::int[],
	        (ARRAY['{Nginx 1.30.6}', '{Nginx 1.30.6,PHP 8.3.1}', '{Apache 2.4,WordPress 6.5}', '{}'])[1 + a.n % 4]::text[],
	        (ARRAY['{http,https,nginx}', '{https,nginx,php}', '{http,https,ssh,apache,wordpress}', '{}', '{http,https,postgresql}'])[1 + a.n % 5]::text[]
	 FROM (SELECT a.*, row_number() OVER () AS n FROM assets a WHERE a.type = 'subdomain') a WHERE a.n % 5 <> 0`,
	`INSERT INTO asset_sources (asset_id, tool_id, provider)
	 SELECT a.id, t.tool, t.provider FROM assets a, (VALUES ('subfinder', 'crtsh'), ('dnsx', '')) t(tool, provider) WHERE a.type = 'subdomain'`,
	`INSERT INTO observations (id, project_id, scan_id, asset_id, tool_id, provider, attributes)
	 SELECT uuidv7(), a.project_id, s.id, a.id, 'dnsx', '', '{"records": {"A": ["203.0.113.1"]}}'::jsonb
	 FROM assets a JOIN LATERAL (SELECT id FROM scans s WHERE s.project_id = a.project_id ORDER BY id DESC LIMIT 5) s ON true WHERE a.type = 'subdomain'`,
	`INSERT INTO events (id, project_id, type, severity, asset_id, scan_id, occurred_at, summary, baseline, dedup_key)
	 SELECT uuidv7(), a.project_id, t.typ, t.sev, a.id, s.id, now() - (a.n % 30) * interval '1 day' - (t.k * interval '1 hour'), t.typ || ' on ' || a.value, t.k = 1 AND a.n % 2 = 0,
	        md5(a.id::text || t.typ)
	 FROM (SELECT a.*, row_number() OVER () AS n FROM assets a WHERE a.type = 'subdomain') a
	 JOIN LATERAL (SELECT id FROM scans s WHERE s.project_id = a.project_id ORDER BY id DESC LIMIT 1) s ON true,
	 (VALUES (1, 'ASSET_DISCOVERED', 'medium'), (2, 'PORT_OPENED', 'medium'), (3, 'DNS_RECORD_ADDED', 'low')) t(k, typ, sev)`,
	`INSERT INTO vulnerabilities (id, project_id, asset_id, template_id, matcher, matched_at, endpoint, name, severity, description, tags, status, first_seen_at, last_seen_at)
	 SELECT uuidv7(), a.project_id, a.id, 'template-' || (a.n % 300), '', 'https://' || a.value || '/path', 'https://' || a.value, 'Finding ' || (a.n % 300),
	        (ARRAY['info', 'low', 'medium', 'high', 'critical'])[1 + a.n % 5], 'Description of the finding.', '{cve,exposure}',
	        CASE WHEN a.n % 5 = 0 THEN 'resolved' ELSE 'open' END, now() - (a.n % 60) * interval '1 day', now()
	 FROM (SELECT a.*, row_number() OVER () AS n FROM assets a WHERE a.type = 'subdomain') a WHERE a.n % 10 = 0`,
	`INSERT INTO notification_channels (id, kind, name, enabled, config, secret, event_types, min_severity)
	 VALUES (uuidv7(), 'webhook', 'bench', false, '{}', '\x00', '{}', 'low')`,
	`INSERT INTO notification_deliveries (id, channel_id, project_id, scan_id, kind, state, event_count, body, delivered_at)
	 SELECT uuidv7(), (SELECT id FROM notification_channels LIMIT 1), s.project_id, s.id, 'scan', 'DELIVERED', 5, repeat('line of a digest ', 40), now() FROM scans s`,
	`ANALYZE`,
}

type benchRow struct {
	name                    string
	status                  int
	bytes                   int
	avg, p50, p95, p99, max time.Duration
	queries                 float64 // per request; -1 when pg_stat_statements is not loaded
	dbMillis                float64 // per request
	allocKB                 float64 // Go heap allocated per request, whole test process
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	i := int(float64(len(sorted)-1)*p + 0.5)
	return sorted[i]
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1f", float64(d.Microseconds())/1000) }

func TestBenchAPI(t *testing.T) {
	sizes := os.Getenv("WATCHTOWER_BENCH_SIZES")
	if sizes == "" {
		sizes = "1000,10000"
	}
	label := os.Getenv("WATCHTOWER_BENCH_LABEL")
	if label == "" {
		label = "run"
	}
	var report strings.Builder
	fmt.Fprintf(&report, "\n## %s — %s\n\nGo %s, %d CPU visible to the test, PostgreSQL in a throwaway container. Requests are sent one after the other over loopback HTTP to an API instance in the test process (race detector off).\n",
		label, time.Now().UTC().Format("2006-01-02 15:04 UTC"), runtime.Version(), runtime.NumCPU())
	for _, f := range strings.Split(sizes, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 10 {
			t.Fatalf("bad size %q", f)
		}
		benchOne(t, n, &report)
	}
	t.Log(report.String())
	if out := os.Getenv("WATCHTOWER_BENCH_OUT"); out != "" {
		fh, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer fh.Close()
		if _, err := fh.WriteString(report.String()); err != nil {
			t.Fatal(err)
		}
	}
}

func benchOne(t *testing.T, n int, report *strings.Builder) {
	e := newEnv(t, nil)
	ctx := context.Background()
	admin := e.setupAdmin()
	admin.http.Timeout = 5 * time.Minute

	// pg_stat_statements, when the server loaded it, counts queries and database time per request.
	base := os.Getenv("WATCHTOWER_TEST_DATABASE_URL")
	var dbName string
	if err := e.pool.QueryRow(ctx, "SELECT current_database()").Scan(&dbName); err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	stats := false
	if _, err := owner.Exec(ctx, "CREATE EXTENSION IF NOT EXISTS pg_stat_statements"); err == nil {
		if _, err := owner.Exec(ctx, "SELECT pg_stat_statements_reset()"); err == nil {
			stats = true
		}
	}
	counters := func() (calls, millis float64) {
		if !stats {
			return -1, -1
		}
		_ = owner.QueryRow(ctx, `SELECT COALESCE(sum(s.calls), 0)::float8, COALESCE(sum(s.total_exec_time), 0)::float8
			FROM pg_stat_statements s JOIN pg_database d ON d.oid = s.dbid WHERE d.datname = $1`, dbName).Scan(&calls, &millis)
		return calls, millis
	}

	seedStart := time.Now()
	for _, q := range benchSeed {
		var err error
		if strings.Contains(q, "$1") {
			_, err = e.pool.Exec(ctx, q, n)
		} else {
			_, err = e.pool.Exec(ctx, q)
		}
		if err != nil {
			t.Fatalf("seed: %v\n%s", err, q)
		}
	}
	seedTook := time.Since(seedStart)
	var project uuid.UUID
	if err := e.pool.QueryRow(ctx, "SELECT id FROM projects ORDER BY slug LIMIT 1").Scan(&project); err != nil {
		t.Fatal(err)
	}
	var sizeMB float64
	_ = e.pool.QueryRow(ctx, "SELECT pg_database_size(current_database()) / 1048576.0").Scan(&sizeMB)
	counts := map[string]int64{}
	for _, tbl := range []string{"assets", "host_profiles", "observations", "events", "vulnerabilities", "scans", "tool_executions", "notification_deliveries"} {
		var c int64
		_ = e.pool.QueryRow(ctx, "SELECT count(*) FROM "+tbl).Scan(&c)
		counts[tbl] = c
	}

	pid := project.String()
	deep := strconv.Itoa(max(0, n-50))
	endpoints := []struct {
		name, path string
		reps       int
	}{
		{"Overview (dashboard)", "/api/v1/dashboard", 25},
		{"Project list", "/api/v1/projects", 25},
		{"Project detail", "/api/v1/projects/" + pid, 25},
		{"Assets, first page, all projects", "/api/v1/assets?limit=50", 25},
		{"Assets, first page, one project", "/api/v1/assets?limit=50&project_id=" + pid, 25},
		{"Assets, last page (offset " + deep + ")", "/api/v1/assets?limit=50&offset=" + deep, 15},
		{"Assets, search by part of a name", "/api/v1/assets?limit=50&q=" + url.QueryEscape("host-12"), 25},
		{"Assets, filter by service", "/api/v1/assets?limit=50&service=postgresql", 25},
		{"Assets, filter by open port", "/api/v1/assets?limit=50&port=5432", 25},
		{"Assets, filter by HTTP status", "/api/v1/assets?limit=50&http_status=403", 25},
		{"Asset export (CSV), one project", "/api/v1/assets/export?project_id=" + pid, 5},
		{"Services list for the filter", "/api/v1/assets/services", 15},
		{"Events, first page", "/api/v1/events?limit=50", 25},
		{"Events, deep page (offset " + deep + ")", "/api/v1/events?limit=50&offset=" + deep, 15},
		{"Alerts, first page", "/api/v1/alerts?limit=50", 25},
		{"Vulnerabilities, first page", "/api/v1/vulnerabilities?limit=50", 25},
		{"Vulnerability report of a project", "/api/v1/projects/" + pid + "/vulnerability-report", 10},
		{"Scans, first page", "/api/v1/scans?limit=50", 25},
		{"Tools", "/api/v1/tools", 15},
	}
	var rows []benchRow
	for _, ep := range endpoints {
		for i := 0; i < 2; i++ { // warm up: plans, caches
			admin.do("GET", ep.path, nil)
		}
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		c0, t0 := counters()
		row := benchRow{name: ep.name}
		var took []time.Duration
		for i := 0; i < ep.reps; i++ {
			start := time.Now()
			r := admin.do("GET", ep.path, nil)
			took = append(took, time.Since(start))
			row.status, row.bytes = r.status, len(r.body)
		}
		c1, t1 := counters()
		runtime.ReadMemStats(&m1)
		sort.Slice(took, func(i, j int) bool { return took[i] < took[j] })
		var sum time.Duration
		for _, d := range took {
			sum += d
		}
		row.avg, row.p50, row.p95, row.p99, row.max = sum/time.Duration(len(took)), percentile(took, 0.50), percentile(took, 0.95), percentile(took, 0.99), took[len(took)-1]
		row.queries, row.dbMillis = -1, -1
		if stats {
			row.queries, row.dbMillis = (c1-c0)/float64(ep.reps), (t1-t0)/float64(ep.reps)
		}
		row.allocKB = float64(m1.TotalAlloc-m0.TotalAlloc) / 1024 / float64(ep.reps)
		rows = append(rows, row)
	}

	// What saving the pre-scan state costs at this size, and what putting it back costs.
	var scanID uuid.UUID
	if err := e.pool.QueryRow(ctx, `INSERT INTO scans (id, project_id, trigger, state) VALUES (uuidv7(), $1, 'manual', 'RUNNING') RETURNING id`, project).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := scansnap.Prepare(ctx, e.pool, scanID, project, 1); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	snapTake := time.Since(start)
	var snapRows int64
	var snapMB float64
	_ = e.pool.QueryRow(ctx, "SELECT count(*), pg_total_relation_size('scan_snapshots') / 1048576.0 FROM scan_snapshots").Scan(&snapRows, &snapMB)
	if _, err := e.pool.Exec(ctx, "UPDATE host_profiles SET ports = ports || 9999 WHERE project_id = $1 AND asset_id IN (SELECT asset_id FROM host_profiles WHERE project_id = $1 LIMIT 500)", project); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if restored, err := scansnap.Prepare(ctx, e.pool, scanID, project, 1); err != nil || !restored {
		t.Fatalf("restore: %v %v", restored, err)
	}
	snapRestore := time.Since(start)

	fmt.Fprintf(report, "\n### %d hosts\n\nRows: %d assets (hosts, DNS records), %d host profiles, %d observations, %d events, %d findings, %d scans, %d tool runs, %d deliveries. Database size %.0f MB. Filled in %s.\n\n",
		n, counts["assets"], counts["host_profiles"], counts["observations"], counts["events"], counts["vulnerabilities"], counts["scans"], counts["tool_executions"], counts["notification_deliveries"], sizeMB, seedTook.Round(time.Millisecond))
	fmt.Fprintf(report, "| Request | Status | Avg ms | P50 ms | P95 ms | P99 ms | Max ms | Queries | DB ms | Response KB | Go heap KB |\n|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range rows {
		q, d := "n/a", "n/a"
		if r.queries >= 0 {
			q, d = fmt.Sprintf("%.0f", r.queries), fmt.Sprintf("%.1f", r.dbMillis)
		}
		fmt.Fprintf(report, "| %s | %d | %s | %s | %s | %s | %s | %s | %s | %.0f | %.0f |\n", r.name, r.status, ms(r.avg), ms(r.p50), ms(r.p95), ms(r.p99), ms(r.max), q, d, float64(r.bytes)/1024, r.allocKB)
	}
	fmt.Fprintf(report, "\nState saved before a scan of one project (%d of the %d hosts): %d rows, %.1f MB, saved in %s; put back after 500 changed host profiles in %s.\n",
		n/benchProjects, n, snapRows, snapMB, snapTake.Round(time.Millisecond), snapRestore.Round(time.Millisecond))
}
