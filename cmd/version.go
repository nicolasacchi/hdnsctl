package cmd

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/nicolasacchi/hdnsctl/internal/output"
)

type versionInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Built   string `json:"built"`
	Go      string `json:"go"`
	OSArch  string `json:"os_arch"`
}

func newVersionCmd(app *App, version, commit, date string) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			v := versionInfo{version, commit, date, runtime.Version(), runtime.GOOS + "/" + runtime.GOARCH}
			if app.AgentMode || app.Output.Format() != output.FormatTable {
				return app.Output.Print(v, nil)
			}
			fmt.Fprintf(app.out, "hdnsctl %s\n  commit:  %s\n  built:   %s\n  go:      %s\n  os/arch: %s\n", v.Version, v.Commit, v.Built, v.Go, v.OSArch)
			return nil
		},
	}
}
