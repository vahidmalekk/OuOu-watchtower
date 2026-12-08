// Package obs holds logging and metrics.
package obs

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"sync"
)

const redacted = "[REDACTED]"

var sensitiveKey = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|token|authorization|cookie|api[_-]?key|credential|csrf)`)

// Redactor removes registered secret values from everything written to the log, as a second
// line of defence behind key-based masking.
type Redactor struct {
	mu      sync.RWMutex
	secrets [][]byte
}

// Add registers a secret value. Very short values are ignored to avoid mangling ordinary text.
func (r *Redactor) Add(secret string) {
	if r == nil || len(secret) < 8 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.secrets = append(r.secrets, []byte(secret))
}

type redactingWriter struct {
	w io.Writer
	r *Redactor
}

func (rw *redactingWriter) Write(p []byte) (int, error) {
	out := p
	if rw.r != nil {
		rw.r.mu.RLock()
		for _, s := range rw.r.secrets {
			if bytes.Contains(out, s) {
				out = bytes.ReplaceAll(out, s, []byte(redacted))
			}
		}
		rw.r.mu.RUnlock()
	}
	if _, err := rw.w.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// NewLogger returns a JSON logger with UTC timestamps that masks attributes whose key looks
// sensitive and scrubs registered secret values.
func NewLogger(w io.Writer, level string, r *Redactor) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	h := slog.NewJSONHandler(&redactingWriter{w: w, r: r}, &slog.HandlerOptions{
		Level: lvl,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
				a.Value = slog.TimeValue(a.Value.Time().UTC())
				return a
			}
			if a.Value.Kind() != slog.KindGroup && sensitiveKey.MatchString(a.Key) {
				a.Value = slog.StringValue(redacted)
			}
			return a
		},
	})
	return slog.New(h)
}

type ctxKey struct{}

// WithLogger stores a request-scoped logger.
func WithLogger(ctx context.Context, l *slog.Logger) context.Context {
	return context.WithValue(ctx, ctxKey{}, l)
}

// Logger returns the request-scoped logger, or fallback.
func Logger(ctx context.Context, fallback *slog.Logger) *slog.Logger {
	if l, ok := ctx.Value(ctxKey{}).(*slog.Logger); ok {
		return l
	}
	return fallback
}
