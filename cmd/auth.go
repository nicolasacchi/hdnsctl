package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/nicolasacchi/hdnsctl/internal/config"
	"github.com/nicolasacchi/hdnsctl/internal/output"
)

func newAuthCmd(app *App) *cobra.Command {
	c := &cobra.Command{
		Use:   "auth",
		Short: "Manage the Hetzner Cloud API token",
		Long: `Manage where hdnsctl reads its Hetzner Cloud API token from.

Token sources, highest priority first:
  1. env HCLOUD_TOKEN            (same variable as the official hcloud CLI)
  2. env HDNSCTL_TOKEN_FILE      (path of a file holding the token)
  3. ~/.config/hdnsctl/config.yaml, exactly one of:
       token_file: <path>        file with the token, must be mode 0600/0400
       token_command: <command>  run with sh -c; stdout is the token
       token: <token>            inline (config written with mode 0600)

There is no --token flag: command-line arguments leak into ps and shell
history. The token is never printed, logged or included in errors.`,
	}
	c.AddCommand(newAuthLoginCmd(app), newAuthStatusCmd(app), newAuthTestCmd(app), newAuthLogoutCmd(app))
	return c
}

func validateToken(ctx context.Context, app *App, tok string) (int, error) {
	app.redactor.Add(tok)
	c, err := app.newClient(tok, true)
	if err != nil {
		return 0, err
	}
	_, p, err := c.ListZonesPage(ctx, 1, 1)
	if err != nil {
		return 0, fmt.Errorf("token validation (GET /zones?per_page=1): %w", err)
	}
	if p != nil && p.TotalEntries != nil {
		return *p.TotalEntries, nil
	}
	return 0, nil
}

type loginResult struct {
	Source     string `json:"source"`
	ConfigPath string `json:"config_path"`
	Validated  bool   `json:"validated"`
	Zones      *int   `json:"zones,omitempty"`
	DryRun     bool   `json:"dry_run,omitempty"`
}

func newAuthLoginCmd(app *App) *cobra.Command {
	var tokenFile, tokenCommand string
	var skipValidate bool
	c := &cobra.Command{
		Use:   "login",
		Short: "Store a token source in the config file",
		Long: `Store how hdnsctl obtains the API token and validate it with
GET /zones?per_page=1.

  --token-file <path>      store the path of a token file (recommended;
                           the file must not be readable by group/others;
                           a relative path is stored as an absolute one)
  --token-command <cmd>    store a command whose stdout is the token
  (neither)                prompt for the token without echo and store it
                           inline in the config file (mode 0600)

With --token-file and --token-command only the reference is stored, never
the secret.`,
		Example: `  # Token in a private file (recommended)
  install -m 700 -d ~/.config/hdnsctl && install -m 600 /dev/null ~/.config/hdnsctl/token && $EDITOR ~/.config/hdnsctl/token
  hdnsctl auth login --token-file ~/.config/hdnsctl/token

  # Token printed by a password manager
  hdnsctl auth login --token-command 'pass show hetzner/dns-token'

  # Interactive hidden prompt
  hdnsctl auth login`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if tokenFile != "" && tokenCommand != "" {
				return errors.New("use either --token-file or --token-command, not both")
			}
			f, _, err := app.loader.Load()
			if err != nil {
				return err
			}
			next := &config.File{Endpoint: f.Endpoint}
			var tok string
			switch {
			case tokenFile != "":
				// Keep "~/..." as written; store any other relative path as
				// absolute, so later runs from another directory find it.
				if tokenFile != "~" && !strings.HasPrefix(tokenFile, "~/") && !filepath.IsAbs(tokenFile) {
					if tokenFile, err = filepath.Abs(tokenFile); err != nil {
						return fmt.Errorf("token file: %w", err)
					}
				}
				tok, err = config.ReadTokenFile(tokenFile)
				if err != nil {
					return err
				}
				next.TokenFile = tokenFile
			case tokenCommand != "":
				tok, err = app.loader.RunTokenCommand(ctx, tokenCommand)
				if err != nil {
					return err
				}
				next.TokenCommand = tokenCommand
			default:
				if !app.interactive() {
					return errors.New("no terminal to prompt for the token; use --token-file or --token-command")
				}
				fmt.Fprint(app.err, "Hetzner Cloud API token (input hidden): ")
				raw, err := term.ReadPassword(int(os.Stdin.Fd()))
				fmt.Fprintln(app.err)
				if err != nil {
					return fmt.Errorf("read token: %w", err)
				}
				tok = strings.TrimSpace(string(raw))
				if tok == "" {
					return errors.New("empty token")
				}
				next.Token = tok
			}
			app.redactor.Add(tok)
			res := loginResult{DryRun: app.flags.dryRun}
			if !skipValidate {
				n, err := validateToken(ctx, app, tok)
				if err != nil {
					return err
				}
				res.Validated = true
				res.Zones = &n
			}
			path, err := app.loader.Path()
			if err != nil {
				return err
			}
			res.ConfigPath = path
			if !app.flags.dryRun {
				if path, err = app.loader.Save(next); err != nil {
					return err
				}
			}
			switch {
			case next.TokenFile != "":
				res.Source = config.SourceTokenFile + " (" + next.TokenFile + ")"
			case next.TokenCommand != "":
				res.Source = config.SourceTokenCommand + " (" + next.TokenCommand + ")"
			default:
				res.Source = config.SourceToken
			}
			if app.io.Getenv(config.EnvToken) != "" || app.io.Getenv(config.EnvTokenFile) != "" {
				app.Output.Warn("HCLOUD_TOKEN or HDNSCTL_TOKEN_FILE is set and takes precedence over the config file")
			}
			if app.flags.dryRun {
				app.Output.Info("Dry run: config not written.")
			} else {
				app.Output.Success("Saved token source to %s", path)
			}
			return app.Output.Print(res, nil)
		},
	}
	c.Flags().StringVar(&tokenFile, "token-file", "", "Path of a file holding the token (stored as a reference)")
	c.Flags().StringVar(&tokenCommand, "token-command", "", "Command printing the token on stdout (stored as a reference)")
	c.Flags().BoolVar(&skipValidate, "skip-validate", false, "Do not call the API to validate the token")
	return c
}

type statusResult struct {
	Source       string `json:"source"`
	Kind         string `json:"kind"`
	Path         string `json:"path,omitempty"`
	Command      string `json:"command,omitempty"`
	ConfigPath   string `json:"config_path"`
	Configured   bool   `json:"configured"`
	FileReadable *bool  `json:"token_file_ok,omitempty"`
	FileError    string `json:"token_file_error,omitempty"`
	Endpoint     string `json:"endpoint"`
}

func newAuthStatusCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show where the token comes from (never the token itself)",
		Long: `Show which token source applies. The token is never shown, not even
partially. token_command is not executed; use 'hdnsctl auth test' for that.
Exits 1 when the configured token file cannot be used.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			s, _, err := app.loader.Source()
			if err != nil {
				return err
			}
			res := statusResult{Source: s.String(), Kind: s.Kind, Path: s.Path, Command: s.Command,
				ConfigPath: s.ConfigPath, Configured: s.Kind != config.SourceNone, Endpoint: app.endpoint()}
			var broken error
			if s.Kind == config.SourceTokenFile || s.Kind == config.SourceEnvTokenFile {
				_, ferr := config.ReadTokenFile(s.Path)
				ok := ferr == nil
				res.FileReadable = &ok
				if ferr != nil {
					res.FileError = ferr.Error()
					broken = fmt.Errorf("the configured token file cannot be used: %w", ferr)
				}
			}
			const brokenHint = "fix the file (chmod 600, path) or run 'hdnsctl auth login --token-file <absolute path>'"
			if broken != nil && (app.AgentMode || app.Output.Format() != output.FormatTable) {
				app.Output.PrintFailure(res, nil, broken, brokenHint)
				return reported(broken)
			}
			if app.Output.Format() == output.FormatTable && !app.AgentMode {
				w := app.out
				fmt.Fprintf(w, "Token source: %s\n", res.Source)
				fmt.Fprintf(w, "Config file:  %s\n", res.ConfigPath)
				fmt.Fprintf(w, "Endpoint:     %s\n", res.Endpoint)
				if res.FileReadable != nil {
					if *res.FileReadable {
						fmt.Fprintln(w, "Token file:   ok")
					} else {
						fmt.Fprintf(w, "Token file:   %s\n", res.FileError)
					}
				}
				if !res.Configured {
					fmt.Fprintln(w, "Not configured: run 'hdnsctl auth login --token-file <path>' or set HCLOUD_TOKEN.")
				}
				if broken != nil {
					app.Output.PrintError(broken, brokenHint)
					return reported(broken)
				}
				return nil
			}
			return app.Output.Print(res, nil)
		},
	}
}

type testResult struct {
	OK       bool   `json:"ok"`
	Source   string `json:"source"`
	Endpoint string `json:"endpoint"`
	Zones    int    `json:"zones"`
}

func newAuthTestCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "test",
		Short: "Validate the token with GET /zones?per_page=1",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			tok, err := app.apiToken(cmd.Context())
			if err != nil {
				return err
			}
			s, _, _ := app.loader.Source()
			n, err := validateToken(cmd.Context(), app, tok)
			if err != nil {
				return err
			}
			app.Output.Success("Token accepted by %s", app.endpoint())
			return app.Output.Print(testResult{OK: true, Source: s.String(), Endpoint: app.endpoint(), Zones: n}, nil)
		},
	}
}

type logoutResult struct {
	Removed    string `json:"removed"`
	ConfigPath string `json:"config_path"`
	Note       string `json:"note,omitempty"`
}

func newAuthLogoutCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Remove the token source from the config file",
		Long: `Remove token_file, token_command or token from the config file.
A token file itself is left in place; environment variables are not touched.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			f, path, err := app.loader.Load()
			if err != nil {
				return err
			}
			res := logoutResult{ConfigPath: path, Removed: "nothing"}
			switch {
			case f.TokenFile != "":
				res.Removed = "token_file reference (the file itself was not deleted)"
			case f.TokenCommand != "":
				res.Removed = "token_command"
			case f.Token != "":
				res.Removed = "inline token"
			}
			if app.io.Getenv(config.EnvToken) != "" || app.io.Getenv(config.EnvTokenFile) != "" {
				res.Note = "HCLOUD_TOKEN or HDNSCTL_TOKEN_FILE is still set in the environment"
			}
			if res.Removed != "nothing" && !app.flags.dryRun {
				f.TokenFile, f.TokenCommand, f.Token = "", "", ""
				if f.Endpoint == "" {
					if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
						return fmt.Errorf("remove config: %w", err)
					}
				} else if _, err := app.loader.Save(f); err != nil {
					return err
				}
			}
			return app.Output.Print(res, nil)
		},
	}
}
