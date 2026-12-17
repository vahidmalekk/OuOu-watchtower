package api_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// These tests are about an export that is not complete. A file that holds fewer rows than were
// asked for must never look like a finished download, and the audit log must say what happened.
// (Independent review of 17 December 2026, release blocker 5.)

// exportProject creates a project with n hosts whose names are long, so that the file is far
// larger than what the server can hand to the network before the client reads it.
func exportProject(t *testing.T, e *env, admin *client, n int) string {
	t.Helper()
	pid := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Export", "targets": []map[string]any{{"value": "export.example"}}}).json(t)["id"].(string)
	if _, err := e.pool.Exec(context.Background(), `INSERT INTO assets (id, project_id, type, value, scope_status)
		SELECT uuidv7(), $1, 'subdomain', 'h' || g || '-' || repeat('x', 180) || '.export.example', 'in_scope' FROM generate_series(1, $2) g`, pid, n); err != nil {
		t.Fatal(err)
	}
	return pid
}

// lastExportAudit waits for the audit record of the export and returns "outcome details".
func lastExportAudit(t *testing.T, e *env) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var s string
		err := e.pool.QueryRow(context.Background(), `SELECT outcome || ' ' || details::text FROM audit_logs WHERE action = 'asset.export' ORDER BY id DESC LIMIT 1`).Scan(&s)
		if err == nil {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("no audit record of the export: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func dataRows(body []byte) int {
	return strings.Count(string(body), "\n") - 1 // minus the header line
}

// One more row than an export may hold: the export is refused with the reason. It used to answer
// with the first 50,000 rows as if that were everything.
func TestAnExportOverTheLimitIsRefusedNotCutShort(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	pid := exportProject(t, e, admin, 50001)
	r := admin.do("GET", "/api/v1/assets/export?type=subdomain&project_id="+pid, nil)
	if r.status != 422 || !strings.Contains(string(r.body), "50,001") || strings.HasPrefix(r.header.Get("Content-Type"), "text/csv") {
		t.Errorf("export of 50,001 rows: status %d, %s, %d data rows; want a refusal that names the number", r.status, r.header.Get("Content-Type"), dataRows(r.body))
	}
	if a := lastExportAudit(t, e); !strings.HasPrefix(a, "failure ") || !strings.Contains(a, "50001") {
		t.Errorf("audit record of the refused export: %s", a)
	}
	// With one row fewer it is complete, and the audit record says how many rows were sent.
	if _, err := e.pool.Exec(context.Background(), `DELETE FROM assets WHERE id = (SELECT id FROM assets WHERE project_id = $1 AND type = 'subdomain' LIMIT 1)`, pid); err != nil {
		t.Fatal(err)
	}
	r = admin.want(200, "GET", "/api/v1/assets/export?type=subdomain&project_id="+pid, nil)
	if n := dataRows(r.body); n != 50000 || r.header.Get("X-Watchtower-Export-Rows") != "50000" {
		t.Errorf("export of 50,000 rows holds %d, announced %q", n, r.header.Get("X-Watchtower-Export-Rows"))
	}
	if a := lastExportAudit(t, e); !strings.HasPrefix(a, "success ") || !strings.Contains(a, `"rows": 50000`) {
		t.Errorf("audit record of the complete export: %s", a)
	}
}

// The database fails while the export is being written (here: the application loses its right to
// read the table after the first rows went out). The download must end as a broken download, not
// as a shorter file, and the audit log must record a failure with the number of rows sent.
func TestAnExportThatFailsPartWayIsABrokenDownload(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	const total = 30000
	pid := exportProject(t, e, admin, total)
	ctx := context.Background()
	cfg, err := pgx.ParseConfig(os.Getenv("WATCHTOWER_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Database = e.pool.Config().ConnConfig.Database
	owner, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)

	res, err := admin.http.Get(e.url + "/api/v1/assets/export?type=subdomain&project_id=" + pid)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("export: %v %v", res, err)
	}
	defer res.Body.Close()
	first := make([]byte, 64<<10)
	if _, err := io.ReadFull(res.Body, first); err != nil {
		t.Fatal(err)
	}
	// The server is now waiting for the client to read. Take the table away, then read on.
	if _, err := owner.Exec(ctx, "REVOKE SELECT ON assets FROM watchtower_app"); err != nil {
		t.Fatal(err)
	}
	rest, readErr := io.ReadAll(res.Body)
	if _, err := owner.Exec(ctx, "GRANT SELECT ON assets TO watchtower_app"); err != nil {
		t.Fatal(err)
	}
	got := dataRows(append(first, rest...))
	if got >= total {
		t.Fatalf("all %d rows arrived: the fault came too late for this test to prove anything", got)
	}
	if readErr == nil {
		t.Errorf("the download ended normally with %d of %d rows: a short file that looks complete", got, total)
	}
	if a := lastExportAudit(t, e); !strings.HasPrefix(a, "failure ") || !strings.Contains(a, "rows_sent") {
		t.Errorf("audit record of the export that failed part way: %s", a)
	}
}

// The person closes the download after the first rows. The audit log must not say that the export
// succeeded: it did not leave the server.
func TestAnExportTheClientGaveUpIsNotRecordedAsComplete(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	pid := exportProject(t, e, admin, 30000)
	req, _ := http.NewRequest("GET", e.url+"/api/v1/assets/export?type=subdomain&project_id="+pid, nil)
	res, err := admin.http.Do(req)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("export: %v %v", res, err)
	}
	if _, err := io.ReadFull(res.Body, make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	admin.http.CloseIdleConnections()
	deadline := time.Now().Add(15 * time.Second)
	for {
		a := lastExportAudit(t, e)
		if strings.HasPrefix(a, "failure ") && strings.Contains(a, "rows_sent") {
			return
		}
		if strings.HasPrefix(a, "success ") || time.Now().After(deadline) {
			t.Fatalf("audit record of an export the client gave up: %s", fmt.Sprint(a))
		}
		time.Sleep(200 * time.Millisecond)
	}
}
