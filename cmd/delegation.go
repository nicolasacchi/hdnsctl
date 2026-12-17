package cmd

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nicolasacchi/hdnsctl/internal/dnsq"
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

The same parent server is asked for the domain's DS records. Hetzner DNS
does not sign zones: if the parent publishes a DS, switching the
nameservers to Hetzner makes validating resolvers (Google, Cloudflare,
Quad9, ...) answer SERVFAIL for the whole domain. Run this command BEFORE
the switch and look for "DS at parent: none"; with a DS, disable DNSSEC
at the registrar first and wait the DS TTL.

--expect-hetzner exits non-zero unless every delegated nameserver is a
Hetzner one (*.ns.hetzner.com / *.ns.hetzner.de), answers
authoritatively for the domain, and the parent publishes no DS: Hetzner
names that do not serve the zone (never created, or deleted) are a lame
delegation, and a DS left at the parent breaks DNSSEC validation; both
are an outage.

` + ruleOf28Days,
		Example: `  hdnsctl delegation example.com                  # before the switch: check "DS at parent: none"
  hdnsctl delegation example.com --expect-hetzner # after the switch`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			domain := zonefile.NormalizeZone(args[0])
			d, err := app.DNS(timeout, resolver).Delegation(cmd.Context(), domain)
			if err != nil {
				return err
			}
			view := delegationView{Delegation: d, ExpectHetzner: expectHetzner}
			warn := dsWarning(d)
			if warn != "" {
				view.Warnings = []string{warn}
			}
			// The warning goes to stderr after the report (stdout stays
			// parseable); in agent mode it is in data.warnings and the hint.
			warnAfter := func() {
				if warn != "" && !app.Output.AgentMode() {
					app.Output.Warn("%s", warn)
				}
			}
			fail := func(err error, hint string, repeatWarning bool) error {
				app.Output.PrintFailure(view, nil, err, hint)
				if repeatWarning {
					warnAfter()
				}
				return reported(err)
			}
			if expectHetzner && !d.Hetzner {
				err := fmt.Errorf("%s is not delegated to Hetzner", domain)
				if d.DSStatus == dnsq.DSPresent {
					// The advice that matters is not to switch yet.
					return fail(err, warn, false)
				}
				return fail(err, "set the nameservers from 'hdnsctl zones nameservers "+domain+"' at the registrar; parent zone changes can take hours to show up", true)
			}
			if expectHetzner && !d.AllAuthoritative {
				var lame []string
				for _, n := range d.Nameservers {
					if !n.Authoritative {
						lame = append(lame, strings.TrimSuffix(n.Host, "."))
					}
				}
				err := fmt.Errorf("%s is delegated to Hetzner, but %s do(es) not answer authoritatively for it (lame delegation)", domain, strings.Join(lame, ", "))
				return fail(err, "check that the zone exists in Hetzner ('hdnsctl zones get "+domain+"') and that its nameservers match 'hdnsctl zones nameservers "+domain+"'", true)
			}
			if expectHetzner && d.DSStatus == dnsq.DSPresent {
				err := fmt.Errorf("%s is delegated to Hetzner, but the parent zone still publishes a DS (%s): Hetzner DNS does not sign zones, so validating resolvers answer SERVFAIL for the domain", domain, dsSummary(d))
				return fail(err, "remove the DS at the registrar (disable DNSSEC), or point the nameservers back to the provider that signs the zone; resolvers can keep the old DS cached for its TTL", false)
			}
			if err := app.Output.PrintWithHint(view, nil, warn); err != nil {
				return err
			}
			warnAfter()
			return nil
		},
	}
	c.Flags().BoolVar(&expectHetzner, "expect-hetzner", false, "Exit non-zero unless delegated to Hetzner nameservers only, all answering authoritatively, with no DS at the parent")
	c.Flags().DurationVar(&timeout, "timeout", 4*time.Second, "Timeout per DNS query")
	c.Flags().StringVar(&resolver, "resolver", "", "Recursive resolver ip[:port] (default: /etc/resolv.conf)")
	return c
}

// dsWarning explains what the DS state at the parent means for a domain that
// is on, or is going to, Hetzner DNS (which does not sign zones). Empty when
// there is nothing to say.
func dsWarning(d *dnsq.Delegation) string {
	switch d.DSStatus {
	case dnsq.DSPresent:
		if d.Hetzner {
			return fmt.Sprintf("%s is delegated to Hetzner but the parent zone still publishes a DS (%s): Hetzner DNS does not sign zones, so validating resolvers (Google, Cloudflare, Quad9, ...) answer SERVFAIL for the domain, mail included. Remove the DS at the registrar (disable DNSSEC) or point the nameservers back to the provider that signs the zone", d.Domain, dsSummary(d))
		}
		return fmt.Sprintf("the parent zone publishes a DS for %s (%s): the delegation is DNSSEC-signed and Hetzner DNS does not sign zones. Switching the nameservers to Hetzner with this DS in place makes validating resolvers (Google, Cloudflare, Quad9, ...) answer SERVFAIL for the domain, mail included. First remove the DS at the registrar (disable DNSSEC), check that this command shows 'DS at parent: none', wait the DS TTL (%s), then switch", d.Domain, dsSummary(d), ttlHuman(d.DSTTL))
	case dnsq.DSUnknown:
		return fmt.Sprintf("could not read the DS of %s at the parent (%s): check by hand that the parent publishes no DS before switching the nameservers to Hetzner, which does not sign zones", d.Domain, d.DSError)
	}
	return ""
}

func dsSummary(d *dnsq.Delegation) string {
	var tags []string
	for _, ds := range d.DS {
		tags = append(tags, fmt.Sprintf("key tag %d alg %d", ds.KeyTag, ds.Algorithm))
	}
	return fmt.Sprintf("%d record(s): %s; TTL %s", len(d.DS), strings.Join(tags, ", "), ttlHuman(d.DSTTL))
}

func ttlHuman(ttl uint32) string {
	return fmt.Sprintf("%ds = %s", ttl, time.Duration(ttl)*time.Second)
}
