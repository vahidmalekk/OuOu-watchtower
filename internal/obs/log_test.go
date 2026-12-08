package obs

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestSensitiveKeysMasked(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf, "info", &Redactor{})
	l.Info("x", "password", "hunter2hunter2", "api_key", "abcd", "Authorization", "Bearer zzz", "user", "alice")
	out := buf.String()
	for _, leak := range []string{"hunter2hunter2", "abcd", "Bearer zzz"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in %s", leak, out)
		}
	}
	if !strings.Contains(out, "alice") {
		t.Error("non-sensitive value must be kept")
	}
}

func TestRegisteredSecretScrubbedAnywhere(t *testing.T) {
	var buf bytes.Buffer
	r := &Redactor{}
	r.Add("s3cr3t-value-123")
	l := NewLogger(&buf, "info", r)
	l.Info("tool said: key=s3cr3t-value-123 ok", "detail", "prefix s3cr3t-value-123 suffix")
	if strings.Contains(buf.String(), "s3cr3t-value-123") {
		t.Fatalf("secret leaked: %s", buf.String())
	}
}

func TestLogInjectionIsEscapedAndUTC(t *testing.T) {
	var buf bytes.Buffer
	l := NewLogger(&buf, "info", nil)
	l.Info("x", "value", "line1\n{\"level\":\"ERROR\",\"msg\":\"forged\"}")
	if n := strings.Count(strings.TrimSpace(buf.String()), "\n"); n != 0 {
		t.Fatalf("log entry must be a single line, got %d extra", n)
	}
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if ts, _ := m["time"].(string); !strings.HasSuffix(ts, "Z") {
		t.Errorf("timestamp not UTC: %q", ts)
	}
}
