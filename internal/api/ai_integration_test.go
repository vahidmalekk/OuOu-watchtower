package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type aiItem struct {
	ID              string `json:"id"`
	Label           string `json:"label"`
	NeedsKey        bool   `json:"needs_key"`
	BaseURLEditable bool   `json:"base_url_editable"`
	Enabled         bool   `json:"enabled"`
	IsDefault       bool   `json:"is_default"`
	BaseURL         string `json:"base_url"`
	Model           string `json:"model"`
	KeySet          bool   `json:"key_set"`
	KeyHint         string `json:"key_hint"`
	Check           struct {
		State       string   `json:"state"`
		Detail      string   `json:"detail"`
		RequestedAt *string  `json:"requested_at"`
		CheckedAt   *string  `json:"checked_at"`
		Models      []string `json:"models"`
	} `json:"check"`
}

func TestAIProviders(t *testing.T) {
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
	const claudeKey = "sk-ant-test-SECRETVALUE-0123456789abcd"
	const routerKey = "sk-or-v1-OTHERSECRET-9876543210wxyz"

	list := func() map[string]aiItem {
		t.Helper()
		r := admin.want(200, "GET", "/api/v1/ai/providers", nil)
		var out struct {
			Items           []aiItem `json:"items"`
			EncryptionReady bool     `json:"encryption_ready"`
		}
		if err := json.Unmarshal(r.body, &out); err != nil {
			t.Fatal(err)
		}
		if !out.EncryptionReady {
			t.Fatal("encryption_ready is false")
		}
		var order []string
		m := map[string]aiItem{}
		for _, it := range out.Items {
			order = append(order, it.ID)
			m[it.ID] = it
		}
		if strings.Join(order, ",") != "claude,openrouter,ollama,venice,deepseek" {
			t.Fatalf("providers: %v", order)
		}
		for _, secret := range []string{"SECRETVALUE", "OTHERSECRET", "proxy-token"} {
			if bytes.Contains(r.body, []byte(secret)) {
				t.Fatalf("a key is in the listing: %s", r.body)
			}
		}
		return m
	}
	put := func(status int, id string, body map[string]any) aiItem {
		t.Helper()
		r := admin.want(status, "PUT", "/api/v1/ai/providers/"+id, body)
		var it aiItem
		if status == 200 {
			if err := json.Unmarshal(r.body, &it); err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(r.body, []byte("SECRET")) {
				t.Fatalf("a key is in the response: %s", r.body)
			}
		}
		return it
	}
	fields := func(id string, body map[string]any) map[string]any {
		t.Helper()
		r := admin.want(422, "PUT", "/api/v1/ai/providers/"+id, body)
		f, _ := r.json(t)["fields"].(map[string]any)
		if f == nil {
			f, _ = r.json(t)["errors"].(map[string]any)
		}
		if f == nil {
			t.Fatalf("no field errors in %s", r.body)
		}
		return f
	}

	// --- a fresh installation: five providers, nothing stored ---
	all := list()
	for id, it := range all {
		if it.Enabled || it.IsDefault || it.KeySet || it.Model != "" || it.Check.State != "NONE" || it.Check.Models == nil || len(it.Check.Models) != 0 {
			t.Errorf("%s is not blank: %+v", id, it)
		}
	}
	if all["claude"].BaseURL != "https://api.anthropic.com" || all["openrouter"].BaseURL != "https://openrouter.ai/api/v1" || all["venice"].BaseURL != "https://api.venice.ai/api/v1" || all["deepseek"].BaseURL != "https://api.deepseek.com" || all["ollama"].BaseURL != "" {
		t.Errorf("addresses: %q %q %q %q", all["claude"].BaseURL, all["openrouter"].BaseURL, all["venice"].BaseURL, all["ollama"].BaseURL)
	}
	if !all["claude"].NeedsKey || all["ollama"].NeedsKey || !all["ollama"].BaseURLEditable || all["claude"].BaseURLEditable {
		t.Error("provider descriptions are wrong")
	}

	// --- validation ---
	admin.want(404, "PUT", "/api/v1/ai/providers/chatgpt", map[string]any{})
	admin.want(404, "POST", "/api/v1/ai/providers/chatgpt/test", nil)
	admin.want(404, "DELETE", "/api/v1/ai/providers/claude", nil) // nothing stored yet
	if f := fields("claude", map[string]any{"enabled": true}); f["api_key"] == nil || f["model"] == nil {
		t.Errorf("enabling without key and model: %v", f)
	}
	if f := fields("claude", map[string]any{"api_key": "has a space in it"}); f["api_key"] == nil {
		t.Errorf("key with spaces: %v", f)
	}
	if f := fields("claude", map[string]any{"api_key": "short"}); f["api_key"] == nil {
		t.Errorf("short key: %v", f)
	}
	if f := fields("claude", map[string]any{"model": "bad model;name"}); f["model"] == nil {
		t.Errorf("bad model: %v", f)
	}
	if f := fields("claude", map[string]any{"is_default": true}); f["is_default"] == nil {
		t.Errorf("default without enabled: %v", f)
	}
	for _, bad := range []string{"192.168.1.20:11434", "ftp://host", "http://user:pw@host:11434", "http://host/?a=1"} {
		if f := fields("ollama", map[string]any{"base_url": bad}); f["base_url"] == nil {
			t.Errorf("address %q accepted: %v", bad, f)
		}
	}
	if f := fields("ollama", map[string]any{"enabled": true, "model": "llama3.1:8b"}); f["base_url"] == nil {
		t.Errorf("ollama enabled without an address: %v", f)
	}
	admin.want(422, "POST", "/api/v1/ai/providers/claude/test", nil) // no key
	admin.want(422, "POST", "/api/v1/ai/providers/ollama/test", nil) // no address
	for id, it := range list() {
		if it.KeySet || it.Enabled {
			t.Fatalf("a refused request changed %s", id)
		}
	}

	// --- storing a key: write-only, encrypted, bound to its provider ---
	// base_url is not the user's to set for a hosted provider: it is ignored.
	it := put(200, "claude", map[string]any{"api_key": "  " + claudeKey + "  ", "base_url": "http://attacker.example"})
	if !it.KeySet || it.KeyHint != "••••abcd" || it.Enabled || it.BaseURL != "https://api.anthropic.com" || it.Check.State != "NONE" {
		t.Fatalf("after storing a key: %+v", it)
	}
	var raw []byte
	var storedURL string
	if err := e.pool.QueryRow(ctx, `SELECT secret, base_url FROM ai_providers WHERE provider='claude'`).Scan(&raw, &storedURL); err != nil {
		t.Fatal(err)
	}
	if len(raw) < 60 || bytes.Contains(raw, []byte("SECRETVALUE")) || storedURL != "" {
		t.Fatalf("key not encrypted (%d bytes) or address stored (%q)", len(raw), storedURL)
	}
	if pt, err := testBox.Open(raw, "ai:claude"); err != nil || string(pt) != claudeKey {
		t.Fatalf("stored key does not decrypt to the trimmed key: %v", err)
	}
	if _, err := testBox.Open(raw, "ai:openrouter"); err == nil {
		t.Fatal("key ciphertext is not bound to its provider")
	}

	// --- connection test: queued for a worker ---
	r := admin.want(202, "POST", "/api/v1/ai/providers/claude/test", nil)
	var queued aiItem
	_ = json.Unmarshal(r.body, &queued)
	if queued.Check.State != "PENDING" || queued.Check.RequestedAt == nil {
		t.Fatalf("test not queued: %+v", queued.Check)
	}
	// What a worker records (see the worker's tests for the real run).
	if _, err := e.pool.Exec(ctx, `UPDATE ai_providers SET check_state='OK', check_detail='The key was accepted. 2 models are available.',
		models='["claude-opus-5-5","claude-sonnet-5-5"]', checked_at=now() WHERE provider='claude'`); err != nil {
		t.Fatal(err)
	}
	if c := list()["claude"].Check; c.State != "OK" || strings.Join(c.Models, ",") != "claude-opus-5-5,claude-sonnet-5-5" || c.CheckedAt == nil {
		t.Fatalf("check result not shown: %+v", c)
	}

	// --- choosing a model keeps the key and the test result ---
	it = put(200, "claude", map[string]any{"enabled": true, "is_default": true, "model": "claude-opus-5-5"})
	if !it.Enabled || !it.IsDefault || it.Model != "claude-opus-5-5" || !it.KeySet || it.Check.State != "OK" || len(it.Check.Models) != 2 {
		t.Fatalf("after enabling: %+v", it)
	}
	it = put(200, "claude", map[string]any{"enabled": true, "is_default": true, "model": "claude-opus-5-5", "api_key": ""})
	var again []byte
	e.pool.QueryRow(ctx, `SELECT secret FROM ai_providers WHERE provider='claude'`).Scan(&again)
	if !bytes.Equal(raw, again) || !it.KeySet {
		t.Fatal("an empty key field replaced the stored key")
	}

	// --- one default at most ---
	put(200, "openrouter", map[string]any{"enabled": true, "is_default": true, "model": "anthropic/claude-sonnet-5.5", "api_key": routerKey})
	all = list()
	if all["claude"].IsDefault || !all["openrouter"].IsDefault || !all["claude"].Enabled {
		t.Fatalf("default did not move: claude %v, openrouter %v", all["claude"].IsDefault, all["openrouter"].IsDefault)
	}
	var defaults int
	e.pool.QueryRow(ctx, `SELECT count(*) FROM ai_providers WHERE is_default`).Scan(&defaults)
	if defaults != 1 {
		t.Fatalf("%d default providers", defaults)
	}
	// Switching a provider off also takes the default away from it.
	it = put(200, "openrouter", map[string]any{"enabled": false, "model": "anthropic/claude-sonnet-5.5"})
	if it.Enabled || it.IsDefault || !it.KeySet {
		t.Fatalf("after disabling: %+v", it)
	}

	// --- a new key or address makes the old test result meaningless ---
	it = put(200, "claude", map[string]any{"enabled": true, "model": "claude-opus-5-5", "api_key": claudeKey + "X"})
	if it.Check.State != "NONE" || len(it.Check.Models) != 0 || it.Check.Detail != "" {
		t.Fatalf("test result kept after the key changed: %+v", it.Check)
	}
	it = put(200, "ollama", map[string]any{"base_url": "http://192.168.1.20:11434/", "api_key": "proxy-token-12345678"})
	if it.BaseURL != "http://192.168.1.20:11434" || !it.KeySet {
		t.Fatalf("ollama: %+v", it)
	}
	admin.want(202, "POST", "/api/v1/ai/providers/ollama/test", nil)
	it = put(200, "ollama", map[string]any{"base_url": "http://192.168.1.21:11434"})
	if it.Check.State != "NONE" || it.BaseURL != "http://192.168.1.21:11434" {
		t.Fatalf("a queued test survived an address change: %+v", it)
	}
	it = put(200, "ollama", map[string]any{"enabled": true, "base_url": "http://192.168.1.21:11434", "model": "llama3.1:8b"})
	if !it.Enabled || it.Model != "llama3.1:8b" {
		t.Fatalf("ollama enabled: %+v", it)
	}

	// --- removing ---
	admin.want(204, "DELETE", "/api/v1/ai/providers/claude", nil)
	admin.want(404, "DELETE", "/api/v1/ai/providers/claude", nil)
	if c := list()["claude"]; c.KeySet || c.Enabled || c.IsDefault || c.Model != "" || c.Check.State != "NONE" {
		t.Fatalf("after removing: %+v", c)
	}
	var left *[]byte
	e.pool.QueryRow(ctx, `SELECT secret FROM ai_providers WHERE provider='claude'`).Scan(&left)
	if left != nil {
		t.Fatal("the key is still in the database after removing")
	}

	// --- audited, and no key in the audit log or the server log ---
	for action, min := range map[string]int{"ai.provider.update": 8, "ai.provider.test": 2, "ai.provider.delete": 1} {
		if n := e.auditCount(action, "success"); n < min {
			t.Errorf("%s audited %d times, want at least %d", action, n, min)
		}
	}
	var leaked int
	e.pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE details::text LIKE '%SECRET%' OR details::text LIKE '%proxy-token%'`).Scan(&leaked)
	if leaked != 0 {
		t.Error("a key is in the audit log")
	}
	for _, secret := range []string{"SECRETVALUE", "OTHERSECRET", "proxy-token-12345678"} {
		if strings.Contains(e.logs.String(), secret) {
			t.Errorf("a key (%s) is in the server log", secret)
		}
	}
}
