package cmd

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/nicolasacchi/hdnsctl/internal/zonefile"
)

func newDelegationCmd(app *App) *cobra.Command {
	var (
		expectHetzner bool
		timeout       time.Duration
		resolver      string
	)
	c := &cobra.Command{
		Use:   "delegation <domain> [--expect-hetzner]",
		Short: "Show which nameservers the parent zone delegates a domain to",
		Long: `Find the parent zone's servers (via a recursive resolver), ask one of
them non-recursively which NS the registry delegates the domain to, and
check that every delegated nameserver answers authoritatively (AA bit)
with a SOA for the domain. Needs no API token.

--expect-hetzner exits non-zero unless every delegated nameserver is a
Hetzner one (*.ns.hetzner.com / *.ns.hetzner.de).

` + ruleOf28Days,
		Example: `  hdnsctl delegation example.com
  hdnsctl delegation example.com --expect-hetzner`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			domain := zonefile.NormalizeZone(args[0])
			d, err := app.DNS(timeout, resolver).Delegation(cmd.Context(), domain)
			if err != nil {
				return err
			}
			view := delegationView{Delegation: d, ExpectHetzner: expectHetzner}
			if expectHetzner && !d.Hetzner {
				err := fmt.Errorf("%s is not delegated to Hetzner", domain)
				app.Output.PrintFailure(view, nil, err, "set the nameservers from 'hdnsctl zones nameservers "+domain+"' at the registrar; parent zone changes can take hours to show up")
				return reported(err)
			}
			return app.Output.Print(view, nil)
		},
	}
	c.Flags().BoolVar(&expectHetzner, "expect-hetzner", false, "Exit non-zero unless delegated to Hetzner nameservers only")
	c.Flags().DurationVar(&timeout, "timeout", 4*time.Second, "Timeout per DNS query")
	c.Flags().StringVar(&resolver, "resolver", "", "Recursive resolver ip[:port] (default: /etc/resolv.conf)")
	return c
}
