package redact

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestRedactorString(t *testing.T) {
	var r Redactor
	r.Add("s3cr3t-token-value")
	r.Add("")   // ignored
	r.Add("ab") // too short, ignored
	got := r.String("Authorization: Bearer s3cr3t-token-value and ab")
	if strings.Contains(got, "s3cr3t") {
		t.Fatalf("secret not redacted: %q", got)
	}
	if !strings.Contains(got, Placeholder) || !strings.Contains(got, "and ab") {
		t.Fatalf("unexpected redaction: %q", got)
	}
}

func TestRedactorWriter(t *testing.T) {
	var r Redactor
	r.Add("tok-123456")
	var buf bytes.Buffer
	w := r.Writer(&buf)
	n, err := fmt.Fprintf(w, "value=%s\n", "tok-123456")
	if err != nil || n != len("value=tok-123456\n") {
		t.Fatalf("write: n=%d err=%v", n, err)
	}
	if strings.Contains(buf.String(), "tok-123456") {
		t.Fatalf("writer leaked secret: %q", buf.String())
	}
}

func TestNilRedactor(t *testing.T) {
	var r *Redactor
	if r.String("x") != "x" {
		t.Fatal("nil redactor must be identity")
	}
}

func TestHeader(t *testing.T) {
	h := http.Header{}
	h.Set("Authorization", "Bearer abcdef")
	h.Set("Accept", "application/json")
	c := Header(h)
	if c.Get("Authorization") != Placeholder {
		t.Fatalf("Authorization not redacted: %q", c.Get("Authorization"))
	}
	if h.Get("Authorization") != "Bearer abcdef" {
		t.Fatal("original header mutated")
	}
	if c.Get("Accept") != "application/json" {
		t.Fatal("non-secret header changed")
	}
}
