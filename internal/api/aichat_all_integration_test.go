package api_test

import (
	"context"
	"strings"
	"testing"
)

func TestAssistantConversationAboutAllProjects(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.setupAdmin()
	ctx := context.Background()
	for _, role := range []string{"viewer", "operator"} {
		admin.want(201, "POST", "/api/v1/users", map[string]string{"email": role + "@example.com", "display_name": role, "role": role, "password": "Password-for-" + role})
	}
	op, viewer := e.client(), e.client()
	op.login("operator@example.com", "Password-for-operator")
	viewer.login("viewer@example.com", "Password-for-viewer")
	pid := admin.want(201, "POST", "/api/v1/projects", map[string]any{"name": "Example Corp", "targets": []map[string]any{{"value": "example.com"}}}).json(t)["id"].(string)
	admin.want(200, "PUT", "/api/v1/ai/providers/claude", map[string]any{"enabled": true, "model": "claude-opus-5-5", "api_key": "sk-ant-test-SECRETVALUE-0123456789abcd"})

	// Viewers cannot use the assistant, about one project or about all.
	viewer.want(403, "POST", "/api/v1/ai/conversations", map[string]any{"project_id": "all"})
	// Anything that is neither a project nor "all" is refused.
	for _, bad := range []string{"", "ALL", "every", "*"} {
		op.want(422, "POST", "/api/v1/ai/conversations", map[string]any{"project_id": bad})
	}

	conv := op.want(201, "POST", "/api/v1/ai/conversations", map[string]any{"project_id": "all"}).json(t)
	cid := conv["id"].(string)
	if conv["all_projects"] != true || conv["project_id"] != nil || conv["project_name"] != "" {
		t.Fatalf("new conversation about all projects: %v", conv)
	}
	one := op.want(201, "POST", "/api/v1/ai/conversations", map[string]any{"project_id": pid}).json(t)
	if one["all_projects"] != false || one["project_id"] != pid || one["project_name"] != "Example Corp" {
		t.Fatalf("new conversation about one project: %v", one)
	}
	items := op.want(200, "GET", "/api/v1/ai/conversations", nil).json(t)["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("own conversations: %v", items)
	}
	// It is private like any other conversation.
	admin.want(404, "GET", "/api/v1/ai/conversations/"+cid, nil)

	asked := op.want(202, "POST", "/api/v1/ai/conversations/"+cid+"/messages", map[string]any{"content": "Which project is worst off?"}).json(t)
	if a := asked["answer"].(map[string]any); a["state"] != "PENDING" || a["provider"] != "claude" {
		t.Fatalf("answer: %v", a)
	}
	got := op.want(200, "GET", "/api/v1/ai/conversations/"+cid, nil).json(t)["conversation"].(map[string]any)
	if got["all_projects"] != true || got["project_id"] != nil || got["title"] != "Which project is worst off?" {
		t.Fatalf("conversation: %v", got)
	}
	var about string
	if err := e.pool.QueryRow(ctx, `SELECT details->>'project_id' FROM audit_logs WHERE action = 'ai.chat.ask' AND object_id = $1`, cid).Scan(&about); err != nil || about != "all" {
		t.Fatalf("audit entry: project_id=%q (%v), want all", about, err)
	}
	if strings.Contains(e.logs.String(), "Which project is worst off") {
		t.Error("the question is in the server log")
	}

	// Deleting the project removes the conversation about it and keeps the one about all projects.
	admin.want(204, "DELETE", "/api/v1/projects/"+pid, map[string]any{"confirm_name": "Example Corp"})
	items = op.want(200, "GET", "/api/v1/ai/conversations", nil).json(t)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != cid || items[0].(map[string]any)["all_projects"] != true {
		t.Fatalf("conversations after deleting the project: %v", items)
	}
	op.want(204, "DELETE", "/api/v1/ai/conversations/"+cid, nil)
	op.want(404, "GET", "/api/v1/ai/conversations/"+cid, nil)
}
