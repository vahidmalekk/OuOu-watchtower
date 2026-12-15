package api_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestAIReviews(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	ctx := context.Background()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for _, line := range strings.Split(e.logs.String(), "\n") {
			if strings.Contains(line, `"level":"ERROR"`) {
				t.Log(line)
			}
		}
	})
	for _, role := range []string{"viewer", "operator"} {
		admin.want(201, "POST", "/api/v1/users", map[string]string{"email": role + "@example.com", "display_name": role, "role": role, "password": "Password-for-" + role})
	}
	op, viewer := e.client(), e.client()
	op.login("operator@example.com", "Password-for-operator")
	viewer.login("viewer@example.com", "Password-for-viewer")
	pid := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Example Corp", "targets": []map[string]any{{"value": "example.com"}}}).json(t)["id"].(string)

	// A host with a finding and a service scan, and one host without a service scan.
	host, bare, finding := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO assets (id, project_id, type, value, root_domain, status, verification, scope_status) VALUES
		($1, $3, 'subdomain', 'mail.example.com', 'example.com', 'active', 'verified', 'in_scope'),
		($2, $3, 'subdomain', 'www.example.com', 'example.com', 'active', 'verified', 'in_scope')`, host, bare, pid)
	exec(`INSERT INTO host_profiles (asset_id, project_id, ports, port_services, services_checked_at) VALUES
		($1, $2, '{25}', '[{"port":25,"name":"smtp","product":"Postfix smtpd","version":"","info":"","tls":false,"scripts":[]}]', now())`, host, pid)
	exec(`INSERT INTO vulnerabilities (id, project_id, asset_id, template_id, matched_at, endpoint, name, severity)
		VALUES ($1, $2, $3, 'nmap/smtp-open-relay', 'tcp://mail.example.com:25', 'tcp://mail.example.com:25', 'Mail server relays for anyone', 'high')`, finding, pid, host)
	fURL, sURL := "/api/v1/ai/reviews/finding/"+finding.String(), "/api/v1/ai/reviews/services/"+host.String()

	// ---- AI is optional: without a provider nothing is an error, the pages just learn it is off ----
	for name, c := range map[string]*client{"viewer": viewer, "operator": op} {
		st := c.want(200, "GET", "/api/v1/ai/reviews", nil).json(t)
		if st["available"] != false || len(st["items"].([]any)) != 0 {
			t.Fatalf("%s without a provider: %v", name, st)
		}
	}
	op.want(404, "GET", fURL, nil) // nothing has been checked yet
	if r := op.want(409, "POST", fURL, nil); !strings.Contains(string(r.body), "No AI provider is enabled") {
		t.Fatalf("asking without a provider: %s", r.body)
	}

	admin.want(200, "PUT", "/api/v1/ai/providers/claude", map[string]any{"enabled": true, "model": "claude-opus-5-5", "api_key": "sk-ant-test-SECRETVALUE-0123456789abcd"})
	if st := viewer.want(200, "GET", "/api/v1/ai/reviews", nil).json(t); st["available"] != true {
		t.Fatalf("with a provider: %v", st)
	}

	// ---- unknown subjects ----
	op.want(404, "POST", "/api/v1/ai/reviews/finding/00000000-0000-7000-8000-000000000000", nil)
	op.want(404, "POST", "/api/v1/ai/reviews/services/00000000-0000-7000-8000-000000000000", nil)
	op.want(404, "POST", "/api/v1/ai/reviews/screenshots/"+host.String(), nil)
	op.want(404, "POST", "/api/v1/ai/reviews/finding/not-a-uuid", nil)
	if r := op.want(409, "POST", "/api/v1/ai/reviews/services/"+bare.String(), nil); !strings.Contains(string(r.body), "no results for this host") {
		t.Fatalf("a host without a service scan: %s", r.body)
	}

	// ---- asking: operators only; everyone who can see the finding can read the opinion ----
	viewer.want(403, "POST", fURL, nil)
	rev := op.want(202, "POST", fURL, nil).json(t)
	if rev["kind"] != "finding" || rev["subject_id"] != finding.String() || rev["state"] != "PENDING" || rev["provider"] != "claude" || rev["model"] != "claude-opus-5-5" || rev["verdict"] != "" {
		t.Fatalf("queued review: %v", rev)
	}
	if r := op.want(409, "POST", fURL, nil); !strings.Contains(string(r.body), "already running") {
		t.Fatalf("asking twice: %s", r.body)
	}
	if got := viewer.want(200, "GET", fURL, nil).json(t); got["state"] != "PENDING" {
		t.Fatalf("a viewer reads the review: %v", got)
	}
	// What a worker writes (its own tests cover the real run).
	exec(`UPDATE ai_reviews SET state = 'DONE', verdict = 'likely_real', content = 'Why: the relay test passed.', finished_at = now() WHERE vulnerability_id = $1`, finding)
	got := viewer.want(200, "GET", fURL, nil).json(t)
	if got["state"] != "DONE" || got["verdict"] != "likely_real" || got["content"] != "Why: the relay test passed." || got["finished_at"] == nil {
		t.Fatalf("finished review: %v", got)
	}
	op.want(202, "POST", sURL, nil)
	items := viewer.want(200, "GET", "/api/v1/ai/reviews", nil).json(t)["items"].([]any)
	seen := map[string]string{}
	for _, it := range items {
		m := it.(map[string]any)
		seen[m["kind"].(string)+" "+m["subject_id"].(string)] = m["state"].(string) + " " + m["verdict"].(string)
	}
	if len(items) != 2 || seen["finding "+finding.String()] != "DONE likely_real" || seen["services "+host.String()] != "PENDING " {
		t.Fatalf("list of reviews: %v", seen)
	}

	// ---- an opinion never touches the finding ----
	var triage, status string
	if err := e.pool.QueryRow(ctx, `SELECT triage, status FROM vulnerabilities WHERE id = $1`, finding).Scan(&triage, &status); err != nil || triage != "none" || status != "open" {
		t.Fatalf("the finding changed: %s %s %v", triage, status, err)
	}

	// ---- asking again: not within half a minute, then it replaces the earlier opinion ----
	if r := op.want(429, "POST", fURL, nil); !strings.Contains(string(r.body), "a moment ago") {
		t.Fatalf("asking again at once: %s", r.body)
	}
	exec(`UPDATE ai_reviews SET requested_at = now() - interval '2 minutes' WHERE vulnerability_id = $1`, finding)
	again := op.want(202, "POST", fURL, nil).json(t)
	if again["state"] != "PENDING" || again["verdict"] != "" || again["content"] != "" || again["finished_at"] != nil {
		t.Fatalf("asking again must start clean: %v", again)
	}
	var n int
	e.pool.QueryRow(ctx, `SELECT count(*) FROM ai_reviews WHERE vulnerability_id = $1`, finding).Scan(&n)
	if n != 1 {
		t.Fatalf("%d reviews for one finding", n)
	}

	// ---- the hourly limit ----
	var opID uuid.UUID
	e.pool.QueryRow(ctx, `SELECT id FROM users WHERE email = 'operator@example.com'`).Scan(&opID)
	exec(`INSERT INTO vulnerabilities (id, project_id, asset_id, template_id, matched_at, endpoint, name, severity)
		SELECT gen_random_uuid(), $1, $2, 't-' || i, 'https://mail.example.com/' || i, 'https://mail.example.com/' || i, 'Finding ' || i, 'low' FROM generate_series(1, 60) AS i`, pid, host)
	exec(`INSERT INTO ai_reviews (id, kind, project_id, vulnerability_id, state, requested_by)
		SELECT gen_random_uuid(), 'finding', $1, v.id, 'DONE', $2 FROM vulnerabilities v WHERE v.template_id LIKE 't-%' AND v.template_id <> 't-60'`, pid, opID)
	var last uuid.UUID
	e.pool.QueryRow(ctx, `SELECT id FROM vulnerabilities WHERE template_id = 't-60'`).Scan(&last)
	if r := op.want(429, "POST", "/api/v1/ai/reviews/finding/"+last.String(), nil); !strings.Contains(string(r.body), "60 AI checks") {
		t.Fatalf("limit: %s", r.body)
	}
	// Another user is not affected.
	admin.want(202, "POST", "/api/v1/ai/reviews/finding/"+last.String(), nil)

	// ---- audited; switching AI off again leaves existing opinions readable and offers no new ones ----
	if n := e.auditCount("ai.review.request", "success"); n != 4 {
		t.Errorf("ai.review.request audited %d times, want 4", n)
	}
	admin.want(204, "DELETE", "/api/v1/ai/providers/claude", nil)
	if st := viewer.want(200, "GET", "/api/v1/ai/reviews", nil).json(t); st["available"] != false || len(st["items"].([]any)) < 3 {
		t.Fatalf("after removing the provider: available %v, %d items", st["available"], len(st["items"].([]any)))
	}
	viewer.want(200, "GET", fURL, nil)
}
