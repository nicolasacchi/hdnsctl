// Package redact removes secrets from text before it reaches a terminal,
// a log line or an error message.
package redact

import (
	"io"
	"net/http"
	"strings"
	"sync"
)

// Placeholder replaces every redacted secret.
const Placeholder = "[REDACTED]"

// Redactor replaces registered secrets in strings. The zero value is ready
// to use and safe for concurrent use.
type Redactor struct {
	mu      sync.RWMutex
	secrets []string
}

// Add registers a secret. Empty or very short values are ignored so that
// redaction never mangles ordinary output.
func (r *Redactor) Add(secret string) {
	secret = strings.TrimSpace(secret)
	if len(secret) < 4 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.secrets {
		if s == secret {
			return
		}
	}
	r.secrets = append(r.secrets, secret)
}

// String returns s with every registered secret replaced.
func (r *Redactor) String(s string) string {
	if r == nil {
		return s
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, sec := range r.secrets {
		s = strings.ReplaceAll(s, sec, Placeholder)
	}
	return s
}

// Writer wraps w so that every write is redacted first. Writes are
// redacted per call: callers must not split a secret across two writes
// (fmt and slog always write whole lines).
func (r *Redactor) Writer(w io.Writer) io.Writer {
	return &writer{r: r, w: w}
}

type writer struct {
	r *Redactor
	w io.Writer
}

// Unwrap returns the underlying writer (used for terminal detection).
func (w *writer) Unwrap() io.Writer { return w.w }

func (w *writer) Write(p []byte) (int, error) {
	out := w.r.String(string(p))
	if _, err := io.WriteString(w.w, out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Header returns a copy of h with credential headers replaced.
func Header(h http.Header) http.Header {
	c := h.Clone()
	for _, k := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie"} {
		if c.Get(k) != "" {
			c.Set(k, Placeholder)
		}
	}
	return c
}
