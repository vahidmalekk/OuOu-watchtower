package ai

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var talk = []Message{{Role: "user", Content: "How many hosts?"}, {Role: "assistant", Content: "Three."}, {Role: "user", Content: "Which have SSH open?"}}

func chat(t *testing.T, id, base, key, model string, msgs []Message) (Reply, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return Chat(ctx, &http.Client{Timeout: 10 * time.Second}, provider(t, id), base, key, model, "SYSTEM TEXT", msgs, 777)
}

// body decodes a request into a generic map and fails the test on anything but a JSON POST.
func body(t *testing.T, r *http.Request) map[string]any {
	t.Helper()
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
		t.Errorf("want a JSON POST, got %s %q", r.Method, r.Header.Get("Content-Type"))
	}
	raw, _ := io.ReadAll(r.Body)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Errorf("request body is not JSON: %s", raw)
	}
	return m
}

func roles(t *testing.T, v any) string {
	t.Helper()
	var out []string
	for _, m := range v.([]any) {
		out = append(out, m.(map[string]any)["role"].(string))
	}
	return strings.Join(out, ",")
}

func TestClaudeChat(t *testing.T) {
	answer := `{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"thinking","thinking":"hidden"},{"type":"text","text":"Two hosts: "},{"type":"text","text":"a and b."}],"stop_reason":"end_turn","usage":{"input_tokens":1200,"output_tokens":9}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Api-Key") != goodKey || r.Header.Get("Anthropic-Version") != "2023-06-01" || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b := body(t, r)
		// The instructions go in "system", never as a message: the Messages API has no system role.
		if b["model"] != "claude-opus-5-5" || b["max_tokens"] != float64(777) || b["system"] != "SYSTEM TEXT" || roles(t, b["messages"]) != "user,assistant,user" {
			t.Errorf("request: %v", b)
		}
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()

	res, err := chat(t, "claude", srv.URL, goodKey, "claude-opus-5-5", talk)
	if err != nil {
		t.Fatal(err)
	}
	if res.Text != "Two hosts: a and b." || res.Truncated || *res.InputTokens != 1200 || *res.OutputTokens != 9 {
		t.Fatalf("reply: %+v", res)
	}
	answer = `{"content":[{"type":"text","text":"Partial"}],"stop_reason":"max_tokens","usage":{"input_tokens":5,"output_tokens":777}}`
	if res, err = chat(t, "claude", srv.URL, goodKey, "claude-opus-5-5", talk); err != nil || !res.Truncated {
		t.Fatalf("cut-off answer: %+v %v", res, err)
	}
	answer = `{"content":[],"stop_reason":"refusal","usage":{"input_tokens":5,"output_tokens":0}}`
	_, err = chat(t, "claude", srv.URL, goodKey, "claude-opus-5-5", talk)
	wantErr(t, err, "declined to answer")
	answer = `{"content":[{"type":"text","text":"   "}],"stop_reason":"end_turn"}`
	_, err = chat(t, "claude", srv.URL, goodKey, "claude-opus-5-5", talk)
	wantErr(t, err, "empty answer")
	_, err = chat(t, "claude", srv.URL, "sk-wrong-key-000", "claude-opus-5-5", talk)
	wantErr(t, err, "HTTP 401")
}

func TestOpenAIStyleChat(t *testing.T) {
	for _, id := range []string{"openrouter", "venice", "deepseek"} {
		answer := `{"id":"gen-1","choices":[{"index":0,"message":{"role":"assistant","content":"Host a has SSH open."},"finish_reason":"stop"}],"usage":{"prompt_tokens":900,"completion_tokens":7,"total_tokens":907}}`
		status := 200
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/chat/completions" {
				http.NotFound(w, r)
				return
			}
			if !bearerOK(r) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			b := body(t, r)
			first := b["messages"].([]any)[0].(map[string]any)
			if b["model"] != "some/model" || b["max_tokens"] != float64(777) || b["stream"] != false || roles(t, b["messages"]) != "system,user,assistant,user" || first["content"] != "SYSTEM TEXT" {
				t.Errorf("%s request: %v", id, b)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(answer))
		}))
		res, err := chat(t, id, srv.URL+"/api/v1", goodKey, "some/model", talk)
		if err != nil || res.Text != "Host a has SSH open." || res.Truncated || *res.InputTokens != 900 || *res.OutputTokens != 7 {
			t.Fatalf("%s reply: %+v %v", id, res, err)
		}
		answer = `{"choices":[{"message":{"role":"assistant","content":"Cut"},"finish_reason":"length"}]}`
		if res, err = chat(t, id, srv.URL+"/api/v1", goodKey, "some/model", talk); err != nil || !res.Truncated || res.InputTokens != nil {
			t.Fatalf("%s cut-off answer: %+v %v", id, res, err)
		}
		answer = `{"choices":[{"message":{"role":"assistant","content":null},"finish_reason":"stop"}]}`
		_, err = chat(t, id, srv.URL+"/api/v1", goodKey, "some/model", talk)
		wantErr(t, err, "empty answer")
		answer = `{"choices":[]}`
		_, err = chat(t, id, srv.URL+"/api/v1", goodKey, "some/model", talk)
		wantErr(t, err, "contained no reply")
		answer, status = `{"error":{"message":"SECRET-DETAIL model not found"}}`, 400
		_, err = chat(t, id, srv.URL+"/api/v1", goodKey, "some/model", talk)
		wantErr(t, err, "model name may be wrong")
		if strings.Contains(err.Error(), "SECRET-DETAIL") {
			t.Fatalf("%s: the provider's error body reached the message", id)
		}
		status = 402
		_, err = chat(t, id, srv.URL+"/api/v1", goodKey, "some/model", talk)
		wantErr(t, err, "no credit left")
		status = 429
		_, err = chat(t, id, srv.URL+"/api/v1", goodKey, "some/model", talk)
		wantErr(t, err, "HTTP 429")
		srv.Close()
	}
}

func TestOllamaChat(t *testing.T) {
	answer := `{"model":"llama3.1:8b","message":{"role":"assistant","content":"Host a."},"done":true,"done_reason":"stop","prompt_eval_count":3000,"eval_count":4}`
	status := 200
	var sawAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/api/chat" {
			http.NotFound(w, r)
			return
		}
		b := body(t, r)
		opts, _ := b["options"].(map[string]any)
		// Without num_ctx Ollama silently drops most of the project data.
		if b["model"] != "llama3.1:8b" || b["stream"] != false || roles(t, b["messages"]) != "system,user,assistant,user" || opts["num_ctx"] != float64(OllamaContext) || opts["num_predict"] != float64(777) {
			t.Errorf("request: %v", b)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()

	res, err := chat(t, "ollama", srv.URL, "", "llama3.1:8b", talk)
	if err != nil || res.Text != "Host a." || *res.InputTokens != 3000 || *res.OutputTokens != 4 || sawAuth != "" {
		t.Fatalf("reply: %+v %v auth %q", res, err, sawAuth)
	}
	if _, err = chat(t, "ollama", srv.URL, goodKey, "llama3.1:8b", talk); err != nil || sawAuth != "Bearer "+goodKey {
		t.Fatalf("token: %v %q", err, sawAuth)
	}
	answer = `{"message":{"role":"assistant","content":"Cut"},"done_reason":"length"}`
	if res, err = chat(t, "ollama", srv.URL, "", "llama3.1:8b", talk); err != nil || !res.Truncated {
		t.Fatalf("cut-off answer: %+v %v", res, err)
	}
	answer, status = `{"error":"model 'x' not found"}`, 404
	_, err = chat(t, "ollama", srv.URL, "", "llama3.1:8b", talk)
	wantErr(t, err, "does not know this model")
	answer, status = `<html>not ollama</html>`, 200
	_, err = chat(t, "ollama", srv.URL, "", "llama3.1:8b", talk)
	wantErr(t, err, "not the JSON")
}

func TestChatRefusesIncompleteRequestsWithoutSendingAnything(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	_, err := chat(t, "claude", srv.URL, "", "claude-opus-5-5", talk)
	wantErr(t, err, "No API key")
	_, err = chat(t, "claude", srv.URL, goodKey, "", talk)
	wantErr(t, err, "No model")
	_, err = chat(t, "ollama", "", "", "llama3.1:8b", talk)
	wantErr(t, err, "No address")
	_, err = chat(t, "claude", srv.URL, goodKey, "claude-opus-5-5", talk[:2]) // ends with an answer
	wantErr(t, err, "no question")
	_, err = chat(t, "claude", srv.URL, goodKey, "claude-opus-5-5", nil)
	wantErr(t, err, "no question")
	if hits != 0 {
		t.Fatalf("%d requests were sent", hits)
	}
}

// An answer is stored in PostgreSQL, which refuses NUL bytes and invalid UTF-8.
func TestChatAnswerIsMadeStorable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("{\"message\":{\"content\":\"  ok\\u0000 then \xff bad  \"}}"))
	}))
	defer srv.Close()
	res, err := chat(t, "ollama", srv.URL, "", "m", talk)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(res.Text, 0) || res.Text != strings.ToValidUTF8(res.Text, "") || !strings.HasPrefix(res.Text, "ok") || strings.HasSuffix(res.Text, " ") {
		t.Fatalf("answer not cleaned: %q", res.Text)
	}
}
