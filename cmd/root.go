// Package cmd implements the hdnsctl command tree.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/nicolasacchi/clicore/cobrahelp"
	"github.com/nicolasacchi/hdnsctl/internal/agent"
	"github.com/nicolasacchi/hdnsctl/internal/config"
	"github.com/nicolasacchi/hdnsctl/internal/confirm"
	"github.com/nicolasacchi/hdnsctl/internal/dnsq"
	"github.com/nicolasacchi/hdnsctl/internal/hcloud"
	"github.com/nicolasacchi/hdnsctl/internal/output"
	"github.com/nicolasacchi/hdnsctl/internal/redact"
)

// IO bundles the process environment so tests can run commands in-process.
type IO struct {
	In          io.Reader
	Out         io.Writer
	Err         io.Writer
	Getenv      func(string) string
	Interactive func() bool // stdin and stderr are terminals
}

// DefaultIO uses the real process streams and environment.
func DefaultIO() IO {
	return IO{
		In: os.Stdin, Out: os.Stdout, Err: os.Stderr, Getenv: os.Getenv,
		Interactive: func() bool {
			return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
		},
	}
}

// globalFlags are the persistent flags.
type globalFlags struct {
	output      string
	config      string
	yes         bool
	verbose     bool
	debug       bool
	dryRun      bool
	agent       bool
	noColor     bool
	waitTimeout time.Duration
}

// App holds shared dependencies for all commands. There are no package
// globals besides the cobra root built by NewRootCmd.
type App struct {
	io        IO
	out, err  io.Writer // redacted stdout/stderr
	flags     globalFlags
	Output    *output.Printer
	Logger    *slog.Logger
	AgentMode bool
	redactor  *redact.Redactor
	loader    *config.Loader
	client    *hcloud.Client
	token     string
	version   string

	endpointWarned bool

	// dnsHook adjusts DNS clients (tests point host lookups at local servers).
	dnsHook func(*dnsq.Client)
}

// exitError carries an exit code; reported means the error was already
// printed (e.g. inside an agent envelope with data).
type exitError struct {
	code     int
	err      error
	reported bool
}

func (e *exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit code %d", e.code)
	}
	return e.err.Error()
}

func (e *exitError) Unwrap() error { return e.err }

// reported wraps an error that has already been printed.
func reported(err error) error { return &exitError{code: 1, err: err, reported: true} }

// NewRootCmd builds the command tree.
func NewRootCmd(version, commit, date string, stdio IO) (*cobra.Command, *App) {
	if stdio.Getenv == nil {
		stdio.Getenv = os.Getenv
	}
	if stdio.Interactive == nil {
		stdio.Interactive = func() bool { return false }
	}
	app := &App{io: stdio, redactor: &redact.Redactor{}, version: version}
	app.out = app.redactor.Writer(stdio.Out)
	app.err = app.redactor.Writer(stdio.Err)

	root := &cobra.Command{
		Use:   "hdnsctl",
		Short: "CLI for Hetzner DNS (Hetzner Cloud API zones and RRSets)",
		Long: `hdnsctl manages DNS zones and RRSets through the Hetzner Cloud API
(https://api.hetzner.cloud/v1, /zones) and checks DNS servers directly.

It is built for migrations: plan/apply a BIND zone file declaratively,
verify that Hetzner (or any server) serves exactly the intended data,
inspect the delegation at the parent zone, and capture zones that have
no API and no AXFR.

Designed for humans and AI agents: table/json/yaml output, agent-mode
auto-detection with a JSON envelope, and safe defaults (destructive
operations need --yes; agent mode never implies it).`,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			return app.init(cmd)
		},
	}
	root.SetIn(stdio.In)
	root.SetOut(app.out)
	root.SetErr(app.err)

	pf := root.PersistentFlags()
	pf.StringVarP(&app.flags.output, "output", "o", "", "Output format: table, json, yaml (default table; json in agent mode)")
	pf.StringVar(&app.flags.config, "config", "", "Config file (default ~/.config/hdnsctl/config.yaml)")
	pf.BoolVarP(&app.flags.yes, "yes", "y", false, "Confirm destructive operations (never implied by agent mode)")
	pf.BoolVarP(&app.flags.verbose, "verbose", "v", false, "Verbose logging to stderr")
	pf.BoolVar(&app.flags.debug, "debug", false, "Dump API requests/responses to stderr (Authorization redacted)")
	pf.BoolVar(&app.flags.dryRun, "dry-run", false, "Show what would change; send no mutating API request")
	pf.BoolVar(&app.flags.agent, "agent", false, "Force agent mode (JSON envelope output)")
	pf.BoolVar(&app.flags.noColor, "no-color", false, "Disable colored output")
	pf.DurationVar(&app.flags.waitTimeout, "wait-timeout", 5*time.Minute, "How long to wait for each API action to finish")

	root.AddCommand(
		newAuthCmd(app),
		newZonesCmd(app),
		newRecordsCmd(app),
		newPlanCmd(app),
		newApplyCmd(app),
		newVerifyCmd(app),
		newDelegationCmd(app),
		newCaptureCmd(app),
		newVersionCmd(app, version, commit, date),
		newCompletionCmd(app),
	)
	return root, app
}

func (a *App) init(cmd *cobra.Command) error {
	a.AgentMode = a.flags.agent || agent.DetectWith(a.io.Getenv) != ""

	level := slog.LevelWarn
	if a.flags.verbose {
		level = slog.LevelInfo
	}
	if a.flags.debug {
		level = slog.LevelDebug
	}
	var h slog.Handler
	if a.AgentMode {
		h = slog.NewJSONHandler(a.err, &slog.HandlerOptions{Level: level})
	} else {
		h = slog.NewTextHandler(a.err, &slog.HandlerOptions{Level: level})
	}
	a.Logger = slog.New(h)

	format := output.FormatTable
	if a.AgentMode {
		format = output.FormatJSON
	}
	spec := a.flags.output
	if spec == "" {
		spec = a.io.Getenv("HDNSCTL_OUTPUT")
	}
	if spec != "" {
		f, err := output.ParseFormat(spec)
		if err != nil {
			a.Output = output.NewPrinter(a.out, a.err, format, a.AgentMode, a.flags.noColor)
			a.Output.SetCommand(cmd.CommandPath())
			return err
		}
		format = f
	}
	a.Output = output.NewPrinter(a.out, a.err, format, a.AgentMode, a.flags.noColor)
	a.Output.SetCommand(cmd.CommandPath())

	a.loader = &config.Loader{Getenv: a.io.Getenv, ConfigPath: a.flags.config, Stdin: a.io.In, Stderr: a.err}
	return nil
}

// apiToken resolves the token once and registers it for redaction.
func (a *App) apiToken(ctx context.Context) (string, error) {
	if a.token != "" {
		return a.token, nil
	}
	tok, src, err := a.loader.Token(ctx)
	if err != nil {
		return "", err
	}
	a.redactor.Add(tok)
	a.Logger.Info("using API token", "source", src.String())
	a.token = tok
	return tok, nil
}

// API returns the API client, resolving the token on first use. Commands
// that only talk DNS never call it, so they work without a token. With
// --dry-run the client is read-only.
func (a *App) API(ctx context.Context) (*hcloud.Client, error) {
	if a.client != nil {
		return a.client, nil
	}
	tok, err := a.apiToken(ctx)
	if err != nil {
		return nil, err
	}
	c, err := a.newClient(tok, a.flags.dryRun)
	if err != nil {
		return nil, err
	}
	a.client = c
	return a.client, nil
}

// ReadOnlyAPI returns a client that refuses every non-GET request.
func (a *App) ReadOnlyAPI(ctx context.Context) (*hcloud.Client, error) {
	tok, err := a.apiToken(ctx)
	if err != nil {
		return nil, err
	}
	return a.newClient(tok, true)
}

// EnvAllowInsecureEndpoint allows a plain-http API endpoint on a
// non-loopback host.
const EnvAllowInsecureEndpoint = "HDNSCTL_ALLOW_INSECURE_ENDPOINT"

// endpointSource returns the API base URL and where it comes from.
func (a *App) endpointSource() (string, string) {
	if e := a.io.Getenv(config.EnvEndpoint); e != "" {
		return e, "env " + config.EnvEndpoint
	}
	if f, path, err := a.loader.Load(); err == nil && f.Endpoint != "" {
		return f.Endpoint, "config " + path
	}
	return hcloud.DefaultEndpoint, "default"
}

func (a *App) endpoint() string {
	e, _ := a.endpointSource()
	return e
}

// checkEndpoint refuses to send the token in clear text: the endpoint must
// use https, or plain http on a loopback host (local mocks), unless
// HDNSCTL_ALLOW_INSECURE_ENDPOINT=1.
func checkEndpoint(raw string, allowInsecure bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid API endpoint %q (want https://host/path)", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowInsecure || isLoopback(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("refusing to send the API token over plain http to %s: use https (or set %s=1)", u.Host, EnvAllowInsecureEndpoint)
	}
	return fmt.Errorf("API endpoint %q: unsupported scheme %q (want https)", raw, u.Scheme)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// apiEndpoint returns the checked endpoint and warns once on stderr when it
// is not the default (HCLOUD_ENDPOINT is shared with the hcloud CLI, so a
// leftover value would silently redirect the token).
func (a *App) apiEndpoint() (string, error) {
	e, src := a.endpointSource()
	if err := checkEndpoint(e, a.io.Getenv(EnvAllowInsecureEndpoint) == "1"); err != nil {
		return "", fmt.Errorf("%s (from %s)", err, src)
	}
	if e != hcloud.DefaultEndpoint && !a.endpointWarned {
		a.endpointWarned = true
		a.Output.Warn("using API endpoint %s (from %s), not the default %s", e, src, hcloud.DefaultEndpoint)
	}
	return e, nil
}

func (a *App) newClient(token string, readOnly bool) (*hcloud.Client, error) {
	endpoint, err := a.apiEndpoint()
	if err != nil {
		return nil, err
	}
	opts := []hcloud.Option{
		hcloud.WithEndpoint(endpoint),
		hcloud.WithLogger(a.Logger),
		hcloud.WithUserAgent("hdnsctl/" + a.version),
		hcloud.WithReadOnly(readOnly),
		hcloud.WithActionPolling(0, 0, a.flags.waitTimeout),
	}
	if a.flags.debug {
		opts = append(opts, hcloud.WithDebug(a.err))
	}
	return hcloud.New(token, opts...), nil
}

// DNS returns a DNS query client.
func (a *App) DNS(timeout time.Duration, resolver string) *dnsq.Client {
	c := &dnsq.Client{Timeout: timeout, Resolver: resolver}
	if a.dnsHook != nil {
		a.dnsHook(c)
	}
	return c
}

// confirm asks before a destructive operation.
func (a *App) confirm(action, prompt string) error {
	return confirm.Ask(action, prompt, confirm.Options{
		Yes:         a.flags.yes,
		AgentMode:   a.AgentMode,
		Interactive: a.io.Interactive(),
		In:          a.io.In,
		Out:         a.err,
	})
}

// interactive reports whether a human can be asked.
func (a *App) interactive() bool { return !a.AgentMode && a.io.Interactive() }

// hintFor picks a hint for err.
func hintFor(err error) string {
	var ny *confirm.NeedYesError
	switch {
	case errors.As(err, &ny):
		return ny.Hint()
	case errors.Is(err, config.ErrNoToken):
		return "set HCLOUD_TOKEN, or run 'hdnsctl auth login --token-file <path>' (see 'hdnsctl auth --help')"
	}
	return hcloud.Hint(err)
}

// agentFlagIn reports whether args contain --agent (before a "--"), for
// errors raised before flag parsing finished.
func agentFlagIn(args []string) bool {
	for _, a := range args {
		switch a {
		case "--":
			return false
		case "--agent", "--agent=true", "--agent=1":
			return true
		}
	}
	return false
}

// fallbackPrinter is used when an error happens before PersistentPreRunE
// (unknown command or flag, wrong number of arguments): agent mode is
// decided from the environment and the raw arguments.
func (a *App) fallbackPrinter(args []string, cmd *cobra.Command) *output.Printer {
	agentMode := a.AgentMode || agent.DetectWith(a.io.Getenv) != "" || agentFlagIn(args)
	p := output.NewPrinter(a.out, a.err, output.FormatTable, agentMode, true)
	if cmd != nil {
		p.SetCommand(cmd.CommandPath())
	}
	return p
}

// Run executes the command tree with args and returns the exit code.
func Run(root *cobra.Command, app *App, args []string) (code int) {
	var cmd *cobra.Command
	defer func() {
		if r := recover(); r != nil {
			// Never print the panic value raw: it could hold the token.
			err := errors.New("internal error: " + app.redactor.String(fmt.Sprint(r)))
			p := app.Output
			if p == nil {
				p = app.fallbackPrinter(args, cmd)
			}
			if p.AgentMode() {
				p.PrintError(err, "this is a bug in hdnsctl; re-run with --debug and report it")
			} else {
				fmt.Fprintln(app.err, err.Error())
			}
			code = 3
		}
	}()
	root.SetArgs(args)
	err := cobrahelp.Execute(root)
	if err == nil {
		return 0
	}
	cmd, _, _ = root.Find(args) // the command that failed, for its path
	var ee *exitError
	if errors.As(err, &ee) && ee.reported {
		return ee.code
	}
	code = 1
	if errors.As(err, &ee) {
		code = ee.code
	}
	if errors.Is(err, confirm.ErrAborted) {
		fmt.Fprintln(app.err, "Aborted.")
		return code
	}
	p := app.Output
	hint := hintFor(err)
	if p == nil {
		// Cobra failed before PersistentPreRunE: a usage error.
		p = app.fallbackPrinter(args, cmd)
		if hint == "" {
			path := "hdnsctl"
			if cmd != nil {
				path = cmd.CommandPath()
			}
			hint = "run '" + path + " --help' for usage"
		}
	}
	p.PrintError(err, hint)
	return code
}

// Execute runs hdnsctl with the process arguments and returns the exit code.
func Execute(version, commit, date string) int {
	root, app := NewRootCmd(version, commit, date, DefaultIO())
	return Run(root, app, os.Args[1:])
}
