// Command hdnsctl is a CLI for Hetzner DNS through the Hetzner Cloud API.
package main

import (
	"os"

	"github.com/nicolasacchi/hdnsctl/cmd"
)

// Set by -ldflags at build time.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	os.Exit(cmd.Execute(version, commit, date))
}
