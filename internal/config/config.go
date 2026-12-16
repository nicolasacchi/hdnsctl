// Package config loads ~/.config/hdnsctl/config.yaml and resolves the API
// token from exactly one source, without ever printing it.
package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	appName    = "hdnsctl"
	configFile = "config.yaml"
	maxToken   = 4096
)

// Environment variables.
const (
	EnvToken     = "HCLOUD_TOKEN"       // same variable as the official hcloud CLI
	EnvTokenFile = "HDNSCTL_TOKEN_FILE" // path of a file holding the token
	EnvConfigDir = "HDNSCTL_CONFIG_DIR" // overrides the config directory
	EnvEndpoint  = "HCLOUD_ENDPOINT"    // API base URL override (same as hcloud CLI)
)

// File is the config file. Exactly one of TokenFile, TokenCommand and Token
// may be set.
type File struct {
	TokenFile    string `yaml:"token_file,omitempty"`
	TokenCommand string `yaml:"token_command,omitempty"`
	Token        string `yaml:"token,omitempty"`
	Endpoint     string `yaml:"endpoint,omitempty"`
}

// tokenSources returns the names of the token fields that are set.
func (f *File) tokenSources() []string {
	var out []string
	if f.TokenFile != "" {
		out = append(out, "token_file")
	}
	if f.TokenCommand != "" {
		out = append(out, "token_command")
	}
	if f.Token != "" {
		out = append(out, "token")
	}
	return out
}

// Source kinds.
const (
	SourceEnvToken     = "env HCLOUD_TOKEN"
	SourceEnvTokenFile = "env HDNSCTL_TOKEN_FILE"
	SourceTokenFile    = "config token_file"
	SourceTokenCommand = "config token_command"
	SourceToken        = "config token"
	SourceNone         = "none"
)

// Source describes where the token comes from. It never holds the token.
type Source struct {
	Kind       string `json:"kind" yaml:"kind"`
	Path       string `json:"path,omitempty" yaml:"path,omitempty"`
	Command    string `json:"command,omitempty" yaml:"command,omitempty"`
	ConfigPath string `json:"config_path" yaml:"config_path"`
}

func (s Source) String() string {
	switch s.Kind {
	case SourceEnvTokenFile, SourceTokenFile:
		return s.Kind + " (" + s.Path + ")"
	case SourceTokenCommand:
		return s.Kind + " (" + s.Command + ")"
	case SourceToken:
		return s.Kind + " (" + s.ConfigPath + ")"
	}
	return s.Kind
}

// ErrNoToken means no token source is configured.
var ErrNoToken = errors.New("no API token configured")

// Loader resolves config and token.
type Loader struct {
	Getenv     func(string) string
	ConfigPath string        // --config flag; empty = default path
	Stdin      io.Reader     // for token_command (interactive helpers)
	Stderr     io.Writer     // token_command stderr is passed through here
	CmdTimeout time.Duration // token_command timeout (default 2m)
}

func (l *Loader) getenv(k string) string {
	if l.Getenv == nil {
		return os.Getenv(k)
	}
	return l.Getenv(k)
}

// Dir returns the config directory: $HDNSCTL_CONFIG_DIR, else
// $XDG_CONFIG_HOME/hdnsctl, else ~/.config/hdnsctl.
func (l *Loader) Dir() (string, error) {
	if d := l.getenv(EnvConfigDir); d != "" {
		return ExpandHome(d)
	}
	if x := l.getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, appName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("home dir: %w", err)
	}
	return filepath.Join(home, ".config", appName), nil
}

// Path returns the config file path.
func (l *Loader) Path() (string, error) {
	if l.ConfigPath != "" {
		return ExpandHome(l.ConfigPath)
	}
	d, err := l.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, configFile), nil
}

// ExpandHome expands a leading "~/" (or a lone "~").
func ExpandHome(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("expand ~: %w", err)
	}
	return filepath.Join(home, strings.TrimPrefix(p, "~")), nil
}

// Load reads the config file. A missing file yields an empty config.
func (l *Loader) Load() (*File, string, error) {
	path, err := l.Path()
	if err != nil {
		return nil, "", err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &File{}, path, nil
	}
	if err != nil {
		return nil, path, fmt.Errorf("read config: %w", err)
	}
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, path, fmt.Errorf("parse config %s: %w", path, err)
	}
	if f.Token != "" {
		if err := checkPrivate(path); err != nil {
			return nil, path, fmt.Errorf("config %s holds a token: %w", path, err)
		}
	}
	return &f, path, nil
}

// Save writes the config with mode 0600 in a 0700 directory.
func (l *Loader) Save(f *File) (string, error) {
	path, err := l.Path()
	if err != nil {
		return "", err
	}
	if n := len(f.tokenSources()); n > 1 {
		return "", fmt.Errorf("refusing to save a config with %d token sources", n)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("create config dir: %w", err)
	}
	b, err := yaml.Marshal(f)
	if err != nil {
		return "", fmt.Errorf("encode config: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.yaml")
	if err != nil {
		return "", fmt.Errorf("write config: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", fmt.Errorf("chmod config: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return "", fmt.Errorf("write config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("write config: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", fmt.Errorf("write config: %w", err)
	}
	return path, nil
}

// Source reports which token source applies, without reading the token.
func (l *Loader) Source() (Source, *File, error) {
	f, path, err := l.Load()
	if err != nil {
		return Source{ConfigPath: path}, nil, err
	}
	s := Source{ConfigPath: path}
	if l.getenv(EnvToken) != "" {
		s.Kind = SourceEnvToken
		return s, f, nil
	}
	if p := l.getenv(EnvTokenFile); p != "" {
		s.Kind = SourceEnvTokenFile
		s.Path, err = ExpandHome(p)
		return s, f, err
	}
	srcs := f.tokenSources()
	switch {
	case len(srcs) > 1:
		return s, f, fmt.Errorf("config %s sets %s: keep exactly one token source", path, strings.Join(srcs, " and "))
	case len(srcs) == 0:
		s.Kind = SourceNone
		return s, f, nil
	}
	switch srcs[0] {
	case "token_file":
		s.Kind = SourceTokenFile
		s.Path, err = ExpandHome(f.TokenFile)
		// A relative token_file is relative to the config file, not to the
		// current directory (which changes between runs).
		if err == nil && !filepath.IsAbs(s.Path) {
			s.Path = filepath.Join(filepath.Dir(path), s.Path)
		}
	case "token_command":
		s.Kind = SourceTokenCommand
		s.Command = f.TokenCommand
	case "token":
		s.Kind = SourceToken
	}
	return s, f, err
}

// Token resolves the token. Highest priority first: HCLOUD_TOKEN,
// HDNSCTL_TOKEN_FILE, then the single token source of the config file.
func (l *Loader) Token(ctx context.Context) (string, Source, error) {
	s, f, err := l.Source()
	if err != nil {
		return "", s, err
	}
	var tok string
	switch s.Kind {
	case SourceEnvToken:
		tok = strings.TrimSpace(l.getenv(EnvToken))
	case SourceEnvTokenFile, SourceTokenFile:
		tok, err = ReadTokenFile(s.Path)
	case SourceTokenCommand:
		tok, err = l.RunTokenCommand(ctx, s.Command)
	case SourceToken:
		tok = strings.TrimSpace(f.Token)
	default:
		return "", s, ErrNoToken
	}
	if err != nil {
		return "", s, err
	}
	if err := validateToken(tok); err != nil {
		return "", s, fmt.Errorf("%s: %w", s.Kind, err)
	}
	return tok, s, nil
}

func validateToken(tok string) error {
	if tok == "" {
		return errors.New("token is empty")
	}
	if len(tok) > maxToken {
		return errors.New("token is too long")
	}
	if strings.ContainsAny(tok, " \t\r\n") {
		return errors.New("token must be a single word (got several words or lines)")
	}
	return nil
}

// checkPrivate refuses files readable or writable by group or others, like
// ssh does for private keys.
func checkPrivate(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("permissions %04o for %s are too open (group/others can access it); run: chmod 600 %s", perm, path, path)
	}
	return nil
}

// ReadTokenFile reads a token file (content trimmed). The file must not be
// accessible by group or others.
func ReadTokenFile(path string) (string, error) {
	p, err := ExpandHome(path)
	if err != nil {
		return "", err
	}
	if err := checkPrivate(p); err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	f, err := os.Open(p)
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxToken+1))
	if err != nil {
		return "", fmt.Errorf("token file %s: %w", p, err)
	}
	tok := strings.TrimSpace(string(b))
	if err := validateToken(tok); err != nil {
		return "", fmt.Errorf("token file %s: %w", p, err)
	}
	return tok, nil
}

// tokenCommandWaitDelay bounds how long RunTokenCommand waits for the
// command's output pipes after the timeout killed sh: a child that sh left
// behind (e.g. "helper; echo" or a pipeline) can keep stdout open, and
// without it Run would block until that child exits.
const tokenCommandWaitDelay = 2 * time.Second

// RunTokenCommand runs cmd with sh -c and returns its trimmed stdout.
// stderr is passed through; on failure the error never includes stdout.
func (l *Loader) RunTokenCommand(ctx context.Context, cmd string) (string, error) {
	timeout := l.CmdTimeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := exec.CommandContext(ctx, "sh", "-c", cmd)
	c.WaitDelay = tokenCommandWaitDelay
	var out bytes.Buffer
	c.Stdout = &limitedBuffer{buf: &out, max: maxToken + 1}
	if l.Stderr != nil {
		c.Stderr = l.Stderr
	} else {
		c.Stderr = os.Stderr
	}
	if l.Stdin != nil {
		c.Stdin = l.Stdin
	}
	err := c.Run()
	if errors.Is(err, exec.ErrWaitDelay) && ctx.Err() == nil {
		// sh exited 0 but a background child still held stdout open; the
		// output written so far is what sh printed.
		err = nil
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("token_command timed out after %s", timeout)
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return "", fmt.Errorf("token_command failed with exit code %d (its stdout is not shown)", ee.ExitCode())
		}
		return "", fmt.Errorf("token_command could not run: %w", err)
	}
	tok := strings.TrimSpace(out.String())
	if err := validateToken(tok); err != nil {
		return "", fmt.Errorf("token_command output: %w", err)
	}
	return tok, nil
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room > 0 {
		if len(p) > room {
			w.buf.Write(p[:room])
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil
}
