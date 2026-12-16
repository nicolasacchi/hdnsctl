package cmd

import (
	"fmt"
	"strings"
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
Hetzner one (*.ns.hetzner.com / *.ns.hetzner.de) AND answers
authoritatively for the domain: Hetzner names that do not serve the zone
(never created, or deleted) are a lame delegation, i.e. an outage.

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
			if expectHetzner && !d.AllAuthoritative {
				var lame []string
				for _, n := range d.Nameservers {
					if !n.Authoritative {
						lame = append(lame, strings.TrimSuffix(n.Host, "."))
					}
				}
				err := fmt.Errorf("%s is delegated to Hetzner, but %s do(es) not answer authoritatively for it (lame delegation)", domain, strings.Join(lame, ", "))
				app.Output.PrintFailure(view, nil, err, "check that the zone exists in Hetzner ('hdnsctl zones get "+domain+"') and that its nameservers match 'hdnsctl zones nameservers "+domain+"'")
				return reported(err)
			}
			return app.Output.Print(view, nil)
		},
	}
	c.Flags().BoolVar(&expectHetzner, "expect-hetzner", false, "Exit non-zero unless delegated to Hetzner nameservers only, all answering authoritatively")
	c.Flags().DurationVar(&timeout, "timeout", 4*time.Second, "Timeout per DNS query")
	c.Flags().StringVar(&resolver, "resolver", "", "Recursive resolver ip[:port] (default: /etc/resolv.conf)")
	return c
}
