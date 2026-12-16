package config

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const secret = "cfg-secret-token-0123456789"

func loader(t *testing.T, env map[string]string) (*Loader, string) {
	t.Helper()
	dir := t.TempDir()
	if env == nil {
		env = map[string]string{}
	}
	env[EnvConfigDir] = dir
	return &Loader{Getenv: func(k string) string { return env[k] }, Stderr: &bytes.Buffer{}}, dir
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	os.Chmod(path, 0o600) // may not exist yet
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestNoToken(t *testing.T) {
	l, _ := loader(t, nil)
	_, s, err := l.Token(context.Background())
	if !errors.Is(err, ErrNoToken) || s.Kind != SourceNone {
		t.Fatalf("err=%v source=%v", err, s)
	}
}

func TestEnvTokenWins(t *testing.T) {
	l, dir := loader(t, map[string]string{EnvToken: " " + secret + "\n"})
	writeFile(t, filepath.Join(dir, "config.yaml"), "token_command: exit 1\n", 0o600)
	tok, s, err := l.Token(context.Background())
	if err != nil || tok != secret || s.Kind != SourceEnvToken {
		t.Fatalf("tok ok=%v source=%v err=%v", tok == secret, s, err)
	}
}

func TestEnvTokenFile(t *testing.T) {
	dir := t.TempDir()
	tf := filepath.Join(dir, "tok")
	writeFile(t, tf, secret+"\n", 0o600)
	l, _ := loader(t, map[string]string{EnvTokenFile: tf})
	tok, s, err := l.Token(context.Background())
	if err != nil || tok != secret || s.Kind != SourceEnvTokenFile || s.Path != tf {
		t.Fatalf("source=%v err=%v", s, err)
	}
}

func TestTokenFilePermissions(t *testing.T) {
	dir := t.TempDir()
	tf := filepath.Join(dir, "tok")
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660} {
		writeFile(t, tf, secret, mode)
		_, err := ReadTokenFile(tf)
		if err == nil || !strings.Contains(err.Error(), "too open") {
			t.Errorf("mode %o: err = %v", mode, err)
		}
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Fatal("error leaks token")
		}
	}
	writeFile(t, tf, secret, 0o400)
	if tok, err := ReadTokenFile(tf); err != nil || tok != secret {
		t.Fatalf("0400 should be accepted: %v", err)
	}
	writeFile(t, tf, "two words", 0o600)
	if _, err := ReadTokenFile(tf); err == nil {
		t.Error("multi-word token must fail")
	}
	writeFile(t, tf, "  \n", 0o600)
	if _, err := ReadTokenFile(tf); err == nil {
		t.Error("empty token must fail")
	}
	if _, err := ReadTokenFile(dir); err == nil {
		t.Error("directory must fail")
	}
}

func TestConfigTokenFileWithTilde(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	writeFile(t, filepath.Join(home, "hdns.token"), secret, 0o600)
	l, dir := loader(t, nil)
	writeFile(t, filepath.Join(dir, "config.yaml"), "token_file: ~/hdns.token\n", 0o644)
	tok, s, err := l.Token(context.Background())
	if err != nil || tok != secret || s.Kind != SourceTokenFile || s.Path != filepath.Join(home, "hdns.token") {
		t.Fatalf("source=%+v err=%v", s, err)
	}
	if strings.Contains(s.String(), secret) {
		t.Fatal("source string leaks token")
	}
}

func TestTokenCommand(t *testing.T) {
	l, dir := loader(t, nil)
	writeFile(t, filepath.Join(dir, "config.yaml"), "token_command: echo progress >&2; printf '%s\\n' "+secret+"\n", 0o600)
	stderr := &bytes.Buffer{}
	l.Stderr = stderr
	tok, s, err := l.Token(context.Background())
	if err != nil || tok != secret || s.Kind != SourceTokenCommand {
		t.Fatalf("source=%v err=%v", s, err)
	}
	if !strings.Contains(stderr.String(), "progress") {
		t.Errorf("stderr not passed through: %q", stderr.String())
	}
}

// Regression: a child left behind by sh kept stdout open, so the timeout
// was reported but Run blocked until that child exited.
func TestTokenCommandTimeoutDoesNotWaitForChildren(t *testing.T) {
	l, _ := loader(t, nil)
	l.CmdTimeout = 300 * time.Millisecond
	l.Stderr = &bytes.Buffer{}
	start := time.Now()
	_, err := l.RunTokenCommand(context.Background(), "sleep 6; echo "+secret)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v", err)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("RunTokenCommand took %s despite a 300ms timeout", elapsed)
	}
}

// Regression: a relative token_file was resolved against the current
// directory, so it broke as soon as hdnsctl ran from elsewhere.
func TestRelativeTokenFileIsRelativeToConfig(t *testing.T) {
	l, dir := loader(t, nil)
	writeFile(t, filepath.Join(dir, "token"), secret+"\n", 0o600)
	writeFile(t, filepath.Join(dir, "config.yaml"), "token_file: token\n", 0o600)
	tok, s, err := l.Token(context.Background())
	if err != nil || tok != secret || s.Path != filepath.Join(dir, "token") {
		t.Fatalf("source=%v err=%v", s, err)
	}
}

func TestTokenCommandFailureHidesStdout(t *testing.T) {
	l, dir := loader(t, nil)
	writeFile(t, filepath.Join(dir, "config.yaml"), "token_command: echo "+secret+"; exit 3\n", 0o600)
	_, _, err := l.Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "exit code 3") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("error leaks command stdout")
	}
}

func TestInlineTokenNeedsPrivateConfig(t *testing.T) {
	l, dir := loader(t, nil)
	p := filepath.Join(dir, "config.yaml")
	writeFile(t, p, "token: "+secret+"\n", 0o644)
	_, _, err := l.Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "too open") || strings.Contains(err.Error(), secret) {
		t.Fatalf("err = %v", err)
	}
	os.Chmod(p, 0o600)
	tok, s, err := l.Token(context.Background())
	if err != nil || tok != secret || s.Kind != SourceToken {
		t.Fatalf("source=%v err=%v", s, err)
	}
}

func TestSeveralSourcesIsAnError(t *testing.T) {
	l, dir := loader(t, nil)
	writeFile(t, filepath.Join(dir, "config.yaml"), "token_file: /nonexistent\ntoken_command: echo x\n", 0o600)
	_, _, err := l.Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("err = %v", err)
	}
}

func TestUnknownFieldRejected(t *testing.T) {
	l, dir := loader(t, nil)
	writeFile(t, filepath.Join(dir, "config.yaml"), "tokn_file: /x\n", 0o600)
	if _, _, err := l.Load(); err == nil {
		t.Fatal("typo in config must be reported")
	}
}

func TestSavePermissions(t *testing.T) {
	l, dir := loader(t, nil)
	nested := filepath.Join(dir, "sub")
	l.Getenv = func(k string) string {
		if k == EnvConfigDir {
			return nested
		}
		return ""
	}
	path, err := l.Save(&File{Token: secret})
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %o", fi.Mode().Perm())
	}
	di, _ := os.Stat(nested)
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", di.Mode().Perm())
	}
	if _, err := l.Save(&File{Token: secret, TokenFile: "/x"}); err == nil {
		t.Fatal("saving two sources must fail")
	}
	f, _, err := l.Load()
	if err != nil || f.Token != secret {
		t.Fatalf("reload: %v", err)
	}
}
