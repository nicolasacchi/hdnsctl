package cmd

import (
	"github.com/spf13/cobra"
)

func newCompletionCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "completion [bash|zsh|fish|powershell]",
		Short: "Generate shell completion scripts",
		Long: `Generate shell completion scripts for hdnsctl.

Bash:
  source <(hdnsctl completion bash)
Zsh:
  hdnsctl completion zsh > "${fpath[1]}/_hdnsctl"
Fish:
  hdnsctl completion fish > ~/.config/fish/completions/hdnsctl.fish
PowerShell:
  hdnsctl completion powershell | Out-String | Invoke-Expression`,
		DisableFlagsInUseLine: true,
		ValidArgs:             []string{"bash", "zsh", "fish", "powershell"},
		Args:                  cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			root := cmd.Root()
			switch args[0] {
			case "bash":
				return root.GenBashCompletionV2(app.out, true)
			case "zsh":
				return root.GenZshCompletion(app.out)
			case "fish":
				return root.GenFishCompletion(app.out, true)
			default:
				return root.GenPowerShellCompletionWithDesc(app.out)
			}
		},
	}
}
