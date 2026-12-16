package cmd

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nicolasacchi/hdnsctl/internal/dnsq"
	"github.com/nicolasacchi/hdnsctl/internal/plan"
	"github.com/nicolasacchi/hdnsctl/internal/zonefile"
)

func newVerifyCmd(app *App) *cobra.Command {
	var (
		file          string
		servers       []string
		hetzner       bool
		authoritative bool
		manageApexNS  bool
		ignoreTTL     bool
		timeout       time.Duration
		resolver      string
		fo            fileOpts
	)
	c := &cobra.Command{
		Use:   "verify <zone> -f desired.zone [--server host[:port]...] [--hetzner] [--authoritative]",
		Short: "Check that DNS servers serve exactly the RRSets of a zone file",
		Long: `Query every RRSet of the file directly at each server (RD=0, UDP with
TCP fallback on truncation) and compare with the same semantic rules as
plan, including the TTL (--ignore-ttl to skip it). Exits non-zero on any
mismatch, missing RRSet, non-authoritative answer or error.

Servers:
  --server host[:port]   explicit servers (repeatable)
  --hetzner              the zone's assigned Hetzner nameservers (API token needed)
  --authoritative        the nameservers the parent zone currently delegates to

Before the nameserver switch: 'verify --hetzner' proves Hetzner already
serves the intended data. After it: 'verify --authoritative'.

The SOA is never checked; the apex NS only with --manage-apex-ns.`,
		Example: `  hdnsctl verify example.com -f example.com.zone --hetzner
  hdnsctl verify example.com -f example.com.zone --server ns1.example.net --server 192.0.2.53:5353
  hdnsctl verify example.com -f example.com.zone --authoritative`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			zone := zonefile.NormalizeZone(args[0])
			fo.manageApexNSFlag = manageApexNS
			fo.skipUnsupported = true
			desired, err := readZoneFile(app, file, zone, fo)
			if err != nil {
				return err
			}
			var rrsets []zonefile.RRSet
			for _, rs := range desired.RRSets {
				if !plan.Ignore(rs.Name, rs.Type, manageApexNS) {
					rrsets = append(rrsets, rs)
				}
			}
			dc := app.DNS(timeout, resolver)

			targets := append([]string(nil), servers...)
			if hetzner {
				api, err := app.ReadOnlyAPI(ctx)
				if err != nil {
					return err
				}
				z, err := api.GetZone(ctx, zone)
				if err != nil {
					return err
				}
				for _, n := range z.AuthoritativeNameservers.Assigned {
					targets = append(targets, strings.TrimSuffix(n, "."))
				}
			}
			if authoritative {
				d, err := dc.Delegation(ctx, zone)
				if err != nil {
					return fmt.Errorf("find delegated nameservers: %w", err)
				}
				if len(d.Nameservers) == 0 {
					return fmt.Errorf("the parent zone %s does not delegate %s", d.Parent, zone)
				}
				for _, n := range d.NSHosts() {
					targets = append(targets, strings.TrimSuffix(n, "."))
				}
			}
			if len(targets) == 0 {
				return fmt.Errorf("no server to query: use --server, --hetzner or --authoritative")
			}
			view := verifyView{Zone: zone, Skipped: append(append([]zonefile.Dropped(nil), desired.Dropped...), desired.Unsupported...)}
			for _, t := range targets {
				rep := dc.Verify(ctx, t, zone, rrsets, dnsq.VerifyOptions{IgnoreTTL: ignoreTTL})
				view.Servers = append(view.Servers, rep)
				view.OK += rep.OK
				view.Failed += rep.Failed
			}
			if view.Failed > 0 {
				err := fmt.Errorf("verify %s: %d of %d checks failed", zone, view.Failed, view.OK+view.Failed)
				app.Output.PrintFailure(view, nil, err, "fix the zone (hdnsctl plan/apply) or wait for propagation, then verify again")
				return reported(err)
			}
			return app.Output.Print(view, nil)
		},
	}
	c.Flags().StringVarP(&file, "file", "f", "", "Desired state: BIND zone file ('-' = stdin)")
	c.MarkFlagRequired("file")
	c.Flags().StringArrayVar(&servers, "server", nil, "DNS server to query, host[:port] (repeatable)")
	c.Flags().BoolVar(&hetzner, "hetzner", false, "Query the zone's assigned Hetzner nameservers (from the API)")
	c.Flags().BoolVar(&authoritative, "authoritative", false, "Query the nameservers currently delegated by the parent zone")
	c.Flags().BoolVar(&manageApexNS, "manage-apex-ns", false, "Also check the apex NS RRSet")
	c.Flags().BoolVar(&ignoreTTL, "ignore-ttl", false, "Do not compare TTLs")
	c.Flags().DurationVar(&timeout, "timeout", 4*time.Second, "Timeout per DNS query")
	c.Flags().StringVar(&resolver, "resolver", "", "Recursive resolver ip[:port] for --authoritative (default: /etc/resolv.conf)")
	c.Flags().Uint32Var(&fo.defaultTTL, "default-ttl", zonefile.DefaultTTL, "TTL for records without TTL when the file has no $TTL and no earlier TTL")
	return c
}
