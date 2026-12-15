package api_test

import (
	"context"
	"strings"
	"testing"
)

func TestAssistantConversations(t *testing.T) {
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
	admin.want(201, "POST", "/api/v1/users", map[string]string{"email": "second@example.com", "display_name": "second", "role": "operator", "password": "Password-for-second"})
	op, second, viewer := e.client(), e.client(), e.client()
	op.login("operator@example.com", "Password-for-operator")
	second.login("second@example.com", "Password-for-second")
	viewer.login("viewer@example.com", "Password-for-viewer")
	project := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Example Corp", "targets": []map[string]any{{"value": "example.com"}}}).json(t)
	pid := project["id"].(string)

	// --- viewers cannot use the assistant: it sends project data to an outside company ---
	viewer.want(403, "GET", "/api/v1/ai/chat", nil)
	viewer.want(403, "POST", "/api/v1/ai/conversations", map[string]any{"project_id": pid})

	// --- no provider yet: the page is told why, a conversation can exist, a question is refused ---
	st := op.want(200, "GET", "/api/v1/ai/chat", nil).json(t)
	if st["available"] != false || !strings.Contains(st["reason"].(string), "No AI provider is enabled") || st["provider"] != nil {
		t.Fatalf("status without a provider: %v", st)
	}
	op.want(422, "POST", "/api/v1/ai/conversations", map[string]any{"project_id": "not-a-uuid"})
	op.want(422, "POST", "/api/v1/ai/conversations", map[string]any{"project_id": "00000000-0000-7000-8000-000000000000"})
	conv := op.want(201, "POST", "/api/v1/ai/conversations", map[string]any{"project_id": pid}).json(t)
	cid := conv["id"].(string)
	if conv["project_name"] != "Example Corp" || conv["title"] != "" {
		t.Fatalf("new conversation: %v", conv)
	}
	if r := op.want(409, "POST", "/api/v1/ai/conversations/"+cid+"/messages", map[string]any{"content": "Hello?"}); !strings.Contains(string(r.body), "No AI provider is enabled") {
		t.Fatalf("question without a provider: %s", r.body)
	}

	// --- two enabled providers and no default: refused with the reason ---
	const key = "sk-ant-test-SECRETVALUE-0123456789abcd"
	admin.want(200, "PUT", "/api/v1/ai/providers/claude", map[string]any{"enabled": true, "model": "claude-opus-5-5", "api_key": key})
	admin.want(200, "PUT", "/api/v1/ai/providers/ollama", map[string]any{"enabled": true, "model": "llama3.1:8b", "base_url": "http://192.168.1.20:11434"})
	if st = op.want(200, "GET", "/api/v1/ai/chat", nil).json(t); st["available"] != false || !strings.Contains(st["reason"].(string), "none is the default") {
		t.Fatalf("status with two providers: %v", st)
	}
	admin.want(200, "PUT", "/api/v1/ai/providers/claude", map[string]any{"enabled": true, "is_default": true, "model": "claude-opus-5-5"})
	st = op.want(200, "GET", "/api/v1/ai/chat", nil).json(t)
	prov, _ := st["provider"].(map[string]any)
	if st["available"] != true || prov["id"] != "claude" || prov["model"] != "claude-opus-5-5" || prov["local"] != false || strings.Contains(string(op.want(200, "GET", "/api/v1/ai/chat", nil).body), "SECRET") {
		t.Fatalf("status: %v", st)
	}

	// --- asking ---
	op.want(422, "POST", "/api/v1/ai/conversations/"+cid+"/messages", map[string]any{"content": "   "})
	op.want(422, "POST", "/api/v1/ai/conversations/"+cid+"/messages", map[string]any{"content": strings.Repeat("é", 4001)})
	asked := op.want(202, "POST", "/api/v1/ai/conversations/"+cid+"/messages", map[string]any{"content": "  Which hosts have SSH open?\n"}).json(t)
	q, a := asked["question"].(map[string]any), asked["answer"].(map[string]any)
	if q["role"] != "user" || q["content"] != "Which hosts have SSH open?" || q["state"] != "DONE" {
		t.Fatalf("question: %v", q)
	}
	if a["role"] != "assistant" || a["state"] != "PENDING" || a["content"] != "" || a["provider"] != "claude" || a["model"] != "claude-opus-5-5" {
		t.Fatalf("answer: %v", a)
	}
	// One answer at a time.
	if r := op.want(409, "POST", "/api/v1/ai/conversations/"+cid+"/messages", map[string]any{"content": "Another"}); !strings.Contains(string(r.body), "still answering") {
		t.Fatalf("second question while waiting: %s", r.body)
	}
	got := op.want(200, "GET", "/api/v1/ai/conversations/"+cid, nil).json(t)
	msgs := got["messages"].([]any)
	if len(msgs) != 2 || msgs[0].(map[string]any)["role"] != "user" || msgs[1].(map[string]any)["role"] != "assistant" {
		t.Fatalf("messages: %v", msgs)
	}
	if got["conversation"].(map[string]any)["title"] != "Which hosts have SSH open?" {
		t.Fatalf("the first question did not become the title: %v", got["conversation"])
	}
	// What a worker writes (the worker's tests cover the real run).
	if _, err := e.pool.Exec(ctx, `UPDATE ai_messages SET state = 'DONE', content = 'None of them.', finished_at = now() WHERE state = 'PENDING'`); err != nil {
		t.Fatal(err)
	}
	if m := op.want(200, "GET", "/api/v1/ai/conversations/"+cid, nil).json(t)["messages"].([]any)[1].(map[string]any); m["state"] != "DONE" || m["content"] != "None of them." {
		t.Fatalf("finished answer: %v", m)
	}
	op.want(202, "POST", "/api/v1/ai/conversations/"+cid+"/messages", map[string]any{"content": "And port 443?"})
	if title := op.want(200, "GET", "/api/v1/ai/conversations/"+cid, nil).json(t)["conversation"].(map[string]any)["title"]; title != "Which hosts have SSH open?" {
		t.Fatalf("a later question changed the title: %v", title)
	}

	// --- a conversation belongs to one user: nobody else can see, extend or delete it, not even an admin ---
	for name, other := range map[string]*client{"another operator": second, "an administrator": admin} {
		if items := other.want(200, "GET", "/api/v1/ai/conversations", nil).json(t)["items"].([]any); len(items) != 0 {
			t.Errorf("%s sees someone else's conversations: %v", name, items)
		}
		other.want(404, "GET", "/api/v1/ai/conversations/"+cid, nil)
		other.want(404, "POST", "/api/v1/ai/conversations/"+cid+"/messages", map[string]any{"content": "Let me in"})
		other.want(404, "DELETE", "/api/v1/ai/conversations/"+cid, nil)
	}
	if items := op.want(200, "GET", "/api/v1/ai/conversations", nil).json(t)["items"].([]any); len(items) != 1 {
		t.Fatalf("own conversations: %v", items)
	}

	// --- the hourly limit counts a user's questions over all conversations ---
	c2 := second.want(201, "POST", "/api/v1/ai/conversations", map[string]any{"project_id": pid}).json(t)["id"].(string)
	if _, err := e.pool.Exec(ctx, `INSERT INTO ai_messages (id, conversation_id, role, content) SELECT gen_random_uuid(), $1, 'user', 'q' FROM generate_series(1, 39)`, c2); err != nil {
		t.Fatal(err)
	}
	second.want(202, "POST", "/api/v1/ai/conversations/"+c2+"/messages", map[string]any{"content": "Question forty"})
	if _, err := e.pool.Exec(ctx, `UPDATE ai_messages SET state = 'DONE' WHERE conversation_id = $1`, c2); err != nil {
		t.Fatal(err)
	}
	c3 := second.want(201, "POST", "/api/v1/ai/conversations", map[string]any{"project_id": pid}).json(t)["id"].(string)
	if r := second.want(429, "POST", "/api/v1/ai/conversations/"+c3+"/messages", map[string]any{"content": "One too many"}); !strings.Contains(string(r.body), "40 questions") {
		t.Fatalf("limit: %s", r.body)
	}
	// Another user is not affected by it.
	if _, err := e.pool.Exec(ctx, `UPDATE ai_messages SET state = 'DONE' WHERE conversation_id = $1`, cid); err != nil {
		t.Fatal(err)
	}
	op.want(202, "POST", "/api/v1/ai/conversations/"+cid+"/messages", map[string]any{"content": "Still fine for me"})

	// --- deleting: the messages go with the conversation; so do they when the project is deleted ---
	op.want(204, "DELETE", "/api/v1/ai/conversations/"+cid, nil)
	op.want(404, "GET", "/api/v1/ai/conversations/"+cid, nil)
	var left int
	e.pool.QueryRow(ctx, `SELECT count(*) FROM ai_messages WHERE conversation_id = $1`, cid).Scan(&left)
	if left != 0 {
		t.Fatalf("%d messages left after deleting the conversation", left)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE scans SET state = 'CANCELLED', finished_at = now() WHERE project_id = $1`, pid); err != nil {
		t.Fatal(err)
	}
	admin.want(204, "DELETE", "/api/v1/projects/"+pid, map[string]any{"confirm_name": "Example Corp"})
	e.pool.QueryRow(ctx, `SELECT count(*) FROM ai_conversations`).Scan(&left)
	if left != 0 {
		t.Fatalf("%d conversations left after deleting the project", left)
	}

	// --- audited without the question; nothing of the conversation in the server log ---
	if n := e.auditCount("ai.chat.ask", "success"); n != 4 {
		t.Errorf("ai.chat.ask audited %d times, want 4", n)
	}
	var leaked int
	e.pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE details::text ILIKE '%ssh%' OR details::text LIKE '%Question forty%'`).Scan(&leaked)
	if leaked != 0 {
		t.Error("a question is in the audit log")
	}
	for _, text := range []string{"Which hosts have SSH open", "None of them.", "Question forty"} {
		if strings.Contains(e.logs.String(), text) {
			t.Errorf("%q is in the server log", text)
		}
	}
}
