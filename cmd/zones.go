package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/miekg/dns"
	"github.com/spf13/cobra"

	"github.com/nicolasacchi/hdnsctl/internal/hcloud"
	"github.com/nicolasacchi/hdnsctl/internal/output"
	"github.com/nicolasacchi/hdnsctl/internal/plan"
	"github.com/nicolasacchi/hdnsctl/internal/zonefile"
)

const ruleOf28Days = `Hetzner deletes zones that are not delegated to Hetzner's nameservers for
more than 28 days: create the zone close to the nameserver switch.`

func newZonesCmd(app *App) *cobra.Command {
	c := &cobra.Command{
		Use:     "zones",
		Aliases: []string{"zone"},
		Short:   "List, create, export, import and delete zones",
	}
	c.AddCommand(
		newZonesListCmd(app), newZonesGetCmd(app), newZonesNameserversCmd(app),
		newZonesCreateCmd(app), newZonesDeleteCmd(app), newZonesExportCmd(app),
		newZonesImportCmd(app), newZonesProtectCmd(app, true), newZonesProtectCmd(app, false),
	)
	return c
}

func zoneColumns() []output.Column {
	return []output.Column{
		{Name: "ID", Field: "id"},
		{Name: "NAME", Field: "name"},
		{Name: "MODE", Field: "mode"},
		{Name: "STATUS", Field: "status"},
		{Name: "TTL", Field: "ttl"},
		{Name: "RECORDS", Field: "record_count"},
		{Name: "PROTECTED", Field: "protection.delete"},
		{Name: "DELEGATION", Field: "authoritative_nameservers.delegation_status"},
	}
}

func newZonesListCmd(app *App) *cobra.Command {
	var name string
	c := &cobra.Command{
		Use:   "list",
		Short: "List zones (all pages)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := app.API(cmd.Context())
			if err != nil {
				return err
			}
			zones, err := api.ListZones(cmd.Context(), zonefile.NormalizeZone(name))
			if err != nil {
				return err
			}
			if zones == nil {
				zones = []hcloud.Zone{}
			}
			return app.Output.Print(zones, zoneColumns())
		},
	}
	c.Flags().StringVar(&name, "name", "", "Only the zone with exactly this name")
	return c
}

func newZonesGetCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "get <zone>",
		Short: "Show a zone",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := app.API(cmd.Context())
			if err != nil {
				return err
			}
			z, err := api.GetZone(cmd.Context(), zonefile.NormalizeZone(args[0]))
			if err != nil {
				return err
			}
			return app.Output.Print(zoneView{z}, nil)
		},
	}
}

func newZonesNameserversCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "nameservers <zone>",
		Aliases: []string{"ns"},
		Short:   "Show the Hetzner nameservers assigned to a zone (to set at the registrar)",
		Long:    "Show the assigned Hetzner nameservers and the delegation Hetzner currently sees.\n\n" + ruleOf28Days,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := app.API(cmd.Context())
			if err != nil {
				return err
			}
			z, err := api.GetZone(cmd.Context(), zonefile.NormalizeZone(args[0]))
			if err != nil {
				return err
			}
			an := z.AuthoritativeNameservers
			v := nameserversView{Zone: z.Name, Assigned: an.Assigned, Delegated: an.Delegated,
				DelegationStatus: an.DelegationStatus, DelegationLastCheck: an.DelegationLastCheck}
			return app.Output.PrintWithHint(v, nil, "first check that 'hdnsctl delegation "+z.Name+"' shows no DS at the parent (Hetzner DNS does not sign zones), set the assigned nameservers at the registrar, then run 'hdnsctl delegation "+z.Name+" --expect-hetzner'")
		},
	}
}

// fileOpts are the zone-file flags shared by create/import/plan/apply/verify.
type fileOpts struct {
	defaultTTL       uint32
	keepSOA          bool
	keepApexNS       bool
	skipUnsupported  bool
	manageApexNSFlag bool
	// forAPI rejects, before any request, what the API would refuse (TTL
	// outside 60..2147483647, names ending with the zone name). verify
	// leaves it off: other servers may legitimately serve such TTLs.
	forAPI bool
}

func readZoneFile(app *App, path, zone string, o fileOpts) (*zonefile.Parsed, error) {
	var r io.Reader
	if path == "-" {
		r = app.io.In
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open zone file: %w", err)
		}
		defer f.Close()
		r = f
	}
	if o.forAPI && o.defaultTTL != 0 {
		if err := zonefile.CheckTTL("--default-ttl", int64(o.defaultTTL)); err != nil {
			return nil, err
		}
	}
	p, err := zonefile.Parse(r, zone, zonefile.Options{DefaultTTL: o.defaultTTL, KeepSOA: o.keepSOA, KeepApexNS: o.keepApexNS || o.manageApexNSFlag})
	if err != nil {
		return nil, err
	}
	if o.forAPI {
		if err := p.CheckAPI(); err != nil {
			return nil, err
		}
	}
	if len(p.Unsupported) > 0 && !o.skipUnsupported {
		var names []string
		for _, u := range p.Unsupported {
			names = append(names, u.Name+"/"+u.Type)
		}
		return nil, fmt.Errorf("the file has record types Hetzner does not support: %s (convert them, or pass --skip-unsupported)", strings.Join(names, ", "))
	}
	return p, nil
}

func reportDropped(app *App, p *zonefile.Parsed) {
	for _, d := range p.Dropped {
		app.Output.Warn("dropped %s/%s from the file (%d record(s): %s): %s", d.Name, d.Type, len(d.Values), strings.Join(d.Values, " | "), d.Reason)
	}
	for _, d := range p.Unsupported {
		app.Output.Warn("skipped %s/%s: %s", d.Name, d.Type, d.Reason)
	}
	for _, w := range p.Warnings {
		app.Output.Warn("%s", w)
	}
}

func (a *App) wait(ctx context.Context, api *hcloud.Client, act *hcloud.Action, what string) error {
	if act == nil {
		return nil
	}
	a.Output.Info("Waiting for action %d (%s)...", act.ID, what)
	if _, err := api.WaitForAction(ctx, act); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

type createZoneResult struct {
	Zone       *hcloud.Zone             `json:"zone,omitempty"`
	Request    *hcloud.CreateZoneOpts   `json:"request,omitempty"`
	Dropped    []zonefile.Dropped       `json:"dropped,omitempty"`
	DryRun     bool                     `json:"dry_run,omitempty"`
	Nameserver []string                 `json:"assigned_nameservers,omitempty"`
	RRSets     []hcloud.RRSetCreateOpts `json:"-"`
}

func (r createZoneResult) Table(w io.Writer) error {
	if r.DryRun {
		fmt.Fprintf(w, "Dry run: would create zone %s (ttl %s) with %d RRSet(s):\n", r.Request.Name, ttlPtr(r.Request.TTL), len(r.Request.RRSets))
		for _, rs := range r.Request.RRSets {
			fmt.Fprintf(w, "  %s/%s ttl %s: %d record(s)\n", rs.Name, rs.Type, ttlPtr(rs.TTL), len(rs.Records))
		}
		return nil
	}
	if err := (zoneView{r.Zone}).Table(w); err != nil {
		return err
	}
	fmt.Fprintln(w, "\nSet these nameservers at the registrar:")
	for _, n := range r.Nameserver {
		fmt.Fprintf(w, "  %s\n", strings.TrimSuffix(n, "."))
	}
	fmt.Fprintf(w, "\nBefore switching, run 'hdnsctl delegation %s' and check 'DS at parent: none':\nHetzner DNS does not sign zones, and a DS left at the registry makes validating\nresolvers answer SERVFAIL for the domain.\n", r.Zone.Name)
	return nil
}

func ttlPtr(t *int) string {
	if t == nil {
		return "default"
	}
	return fmt.Sprintf("%d", *t)
}

func newZonesCreateCmd(app *App) *cobra.Command {
	var ttl int
	var fromFile string
	var o fileOpts
	c := &cobra.Command{
		Use:   "create <domain>",
		Short: "Create a primary zone, optionally with the RRSets of a zone file",
		Long: `Create a primary zone. Hetzner adds a SOA and the assigned NS records.

With --from-file the BIND file is parsed locally and its RRSets are sent
in the create request. The SOA and apex NS of the file are dropped (they
would point the zone at the previous provider) unless --keep-soa /
--keep-apex-ns are given; what is dropped is printed. A $TTL directive
becomes the zone default TTL unless --ttl is set.

` + ruleOf28Days,
		Example: `  hdnsctl zones create example.com
  hdnsctl zones create example.com --from-file example.com.zone --dry-run`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := zonefile.NormalizeZone(args[0])
			req := hcloud.CreateZoneOpts{Name: name, Mode: "primary"}
			if cmd.Flags().Changed("ttl") {
				if err := zonefile.CheckTTL("--ttl", int64(ttl)); err != nil {
					return err
				}
				req.TTL = hcloud.Ptr(ttl)
			}
			res := createZoneResult{DryRun: app.flags.dryRun}
			if fromFile != "" {
				o.forAPI = true
				p, err := readZoneFile(app, fromFile, name, o)
				if err != nil {
					return err
				}
				reportDropped(app, p)
				res.Dropped = p.Dropped
				if req.TTL == nil && p.DirectiveTTL != nil {
					if err := zonefile.CheckTTL("$TTL (the zone default TTL)", int64(*p.DirectiveTTL)); err != nil {
						return err
					}
					req.TTL = hcloud.Ptr(int(*p.DirectiveTTL))
				}
				for _, rs := range p.RRSets {
					recs := make([]hcloud.Record, 0, len(rs.Values))
					for _, v := range rs.Values {
						recs = append(recs, hcloud.Record{Value: v})
					}
					req.RRSets = append(req.RRSets, hcloud.RRSetCreateOpts{Name: rs.Name, Type: rs.Type, TTL: hcloud.Ptr(int(rs.TTL)), Records: recs})
				}
			}
			if app.flags.dryRun {
				res.Request = &req
				return app.Output.Print(res, nil)
			}
			api, err := app.API(ctx)
			if err != nil {
				return err
			}
			z, act, err := api.CreateZone(ctx, req)
			if err != nil {
				return err
			}
			if err := app.wait(ctx, api, act, "create zone "+name); err != nil {
				return err
			}
			if fresh, err := api.GetZone(ctx, name); err == nil {
				z = fresh
			}
			res.Zone = z
			res.Nameserver = z.AuthoritativeNameservers.Assigned
			return app.Output.PrintWithHint(res, nil, "set the assigned nameservers at the registrar after 'hdnsctl verify "+name+" -f <file> --hetzner' passes and 'hdnsctl delegation "+name+"' shows no DS at the parent (Hetzner DNS does not sign zones)")
		},
	}
	c.Flags().IntVar(&ttl, "ttl", 0, "Default TTL of the zone (60..2147483647; default: $TTL of the file, else 3600)")
	c.Flags().StringVar(&fromFile, "from-file", "", "BIND zone file whose RRSets are created with the zone ('-' = stdin)")
	addFileFlags(c, &o, true)
	return c
}

func addFileFlags(c *cobra.Command, o *fileOpts, keepFlags bool) {
	c.Flags().Uint32Var(&o.defaultTTL, "default-ttl", zonefile.DefaultTTL, "TTL for records without TTL when the file has no $TTL and no earlier TTL")
	c.Flags().BoolVar(&o.skipUnsupported, "skip-unsupported", false, "Skip record types Hetzner does not support instead of failing")
	if keepFlags {
		c.Flags().BoolVar(&o.keepSOA, "keep-soa", false, "Keep the SOA of the file instead of dropping it")
		c.Flags().BoolVar(&o.keepApexNS, "keep-apex-ns", false, "Keep the apex NS of the file instead of dropping them")
	}
}

func newZonesDeleteCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <zone>",
		Short: "Delete a zone and all its records (asks for confirmation)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := zonefile.NormalizeZone(args[0])
			api, err := app.API(ctx)
			if err != nil {
				return err
			}
			z, err := api.GetZone(ctx, name)
			if err != nil {
				return err
			}
			if app.flags.dryRun {
				return app.Output.Print(map[string]any{"dry_run": true, "would_delete": z.Name, "records": z.RecordCount}, nil)
			}
			if err := app.confirm("delete zone "+z.Name, fmt.Sprintf("Delete zone %s with %d records?", z.Name, z.RecordCount)); err != nil {
				return err
			}
			act, err := api.DeleteZone(ctx, z.Name)
			if err != nil {
				return err
			}
			if err := app.wait(ctx, api, act, "delete zone "+z.Name); err != nil {
				return err
			}
			app.Output.Success("Deleted zone %s", z.Name)
			return app.Output.Print(map[string]any{"deleted": z.Name}, nil)
		},
	}
}

func newZonesExportCmd(app *App) *cobra.Command {
	var file string
	c := &cobra.Command{
		Use:   "export <zone>",
		Short: "Export the zone file generated by Hetzner (GET /zones/{zone}/zonefile)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := app.API(cmd.Context())
			if err != nil {
				return err
			}
			name := zonefile.NormalizeZone(args[0])
			zf, err := api.ExportZonefile(cmd.Context(), name)
			if err != nil {
				return err
			}
			if file != "" {
				if err := os.WriteFile(file, []byte(zf), 0o644); err != nil {
					return fmt.Errorf("write %s: %w", file, err)
				}
				app.Output.Success("Wrote %s", file)
				return app.Output.Print(map[string]any{"zone": name, "file": file, "bytes": len(zf)}, nil)
			}
			return app.Output.PrintText(zf, map[string]any{"zone": name, "zonefile": zf})
		},
	}
	c.Flags().StringVarP(&file, "file", "f", "", "Write to this file instead of stdout")
	return c
}

type importResult struct {
	Zone     string             `json:"zone"`
	Zonefile string             `json:"zonefile"`
	Dropped  []zonefile.Dropped `json:"dropped,omitempty"`
	Injected []string           `json:"injected,omitempty"`
	ZoneTTL  *ttlChange         `json:"zone_default_ttl_change,omitempty"`
	Plan     *plan.Plan         `json:"plan"`
	DryRun   bool               `json:"dry_run,omitempty"`
	Imported bool               `json:"imported"`
}

// ttlChange is a change of the zone default TTL.
type ttlChange struct {
	From int `json:"from"`
	To   int `json:"to"`
}

func (r importResult) Table(w io.Writer) error {
	if err := (planView{Plan: r.Plan}).Table(w); err != nil {
		return err
	}
	if r.ZoneTTL != nil {
		fmt.Fprintf(w, "Zone default TTL: %d -> %d ($TTL of the file)\n", r.ZoneTTL.From, r.ZoneTTL.To)
	}
	for _, i := range r.Injected {
		fmt.Fprintf(w, "Injected: %s\n", i)
	}
	if r.DryRun {
		fmt.Fprintf(w, "\nDry run: this zone file would be imported:\n\n%s", r.Zonefile)
	} else if r.Imported {
		fmt.Fprintf(w, "Imported into %s.\n", r.Zone)
	}
	return nil
}

func newZonesImportCmd(app *App) *cobra.Command {
	var o fileOpts
	c := &cobra.Command{
		Use:   "import <zone> <file>",
		Short: "Replace ALL RRSets of a zone with a zone file (asks for confirmation)",
		Long: `Import a BIND zone file with POST /zones/{zone}/actions/import_zonefile.

The API "imports a zone file, replacing all resource record sets", and its
import rules require "a SOA record" and "the assigned authoritative Hetzner
nameservers [...] as NS records". hdnsctl therefore drops the SOA and apex
NS of the file (unless --keep-soa / --keep-apex-ns), injects the zone's
current Hetzner SOA and assigned NS, re-renders the file with $ORIGIN set
to the zone, shows the resulting diff and asks for confirmation.

With --keep-apex-ns the file's apex NS must include every assigned Hetzner
nameserver, and with --keep-soa the file must have a SOA; otherwise the
command fails before sending anything. The import also fails while any
RRSet of the zone is change-protected, and a $TTL directive becomes the new
zone default TTL: both are shown in the preview (--dry-run included).

For incremental, reviewable changes prefer 'hdnsctl apply'.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := zonefile.NormalizeZone(args[0])
			o.forAPI = true
			p, err := readZoneFile(app, args[1], name, o)
			if err != nil {
				return err
			}
			if p.DirectiveTTL != nil {
				if err := zonefile.CheckTTL("$TTL (the new zone default TTL)", int64(*p.DirectiveTTL)); err != nil {
					return err
				}
			}
			reportDropped(app, p)
			api, err := app.API(ctx)
			if err != nil {
				return err
			}
			z, err := api.GetZone(ctx, name)
			if err != nil {
				return err
			}
			live, err := api.ListRRSets(ctx, name, "", nil)
			if err != nil {
				return err
			}
			rrsets, injected, err := withHetznerSOAAndNS(p, z, live, o)
			if err != nil {
				return err
			}
			for _, i := range injected {
				app.Output.Info("injecting %s", i)
			}
			ttl := p.DirectiveTTL
			if ttl == nil {
				t := uint32(z.TTL)
				ttl = &t
			}
			content := zonefile.Render(name, ttl, rrsets)

			desired := *p
			desired.RRSets = rrsets
			pl, err := plan.Compute(name, &desired, plan.Live{ZoneTTL: uint32(z.TTL), RRSets: live}, plan.Options{Prune: true, ManageApexNS: o.keepApexNS})
			if err != nil {
				return err
			}
			// Spec: "The import will fail if existing RRSet are `change`
			// protected" - any of them, changed by the file or not.
			for _, l := range live {
				if l.Protection.Change {
					pl.Blockers = append(pl.Blockers, fmt.Sprintf("%s/%s is change-protected: the API refuses import_zonefile while any RRSet is change-protected (remove the protection, or use 'hdnsctl apply')", l.Name, l.Type))
				}
			}
			res := importResult{Zone: name, Zonefile: content, Dropped: p.Dropped, Injected: injected, Plan: pl, DryRun: app.flags.dryRun}
			if p.DirectiveTTL != nil && int(*p.DirectiveTTL) != z.TTL {
				res.ZoneTTL = &ttlChange{From: z.TTL, To: int(*p.DirectiveTTL)}
			}
			if err := pl.Blocked(); err != nil {
				app.Output.PrintFailure(res, nil, err, "fix the problems listed under blockers; nothing was sent")
				return reported(err)
			}
			if app.flags.dryRun {
				return app.Output.Print(res, nil)
			}
			if app.interactive() && !app.flags.yes {
				(planView{Plan: pl}).Table(app.err)
			}
			if err := app.confirm("import a zone file into "+name, fmt.Sprintf("Replace all RRSets of %s (%d create, %d update, %d delete)?", name, pl.Summary.Create, pl.Summary.Update, pl.Summary.Delete)); err != nil {
				return err
			}
			act, err := api.ImportZonefile(ctx, name, content)
			if err != nil {
				return err
			}
			if err := app.wait(ctx, api, act, "import zone file into "+name); err != nil {
				return err
			}
			res.Imported = true
			return app.Output.Print(res, nil)
		},
	}
	addFileFlags(c, &o, true)
	return c
}

// withHetznerSOAAndNS returns the file's RRSets with the zone's live SOA and
// assigned NS added (unless the file's own are kept). Kept ones must still
// satisfy the import rules: a SOA, and every assigned nameserver as apex NS.
func withHetznerSOAAndNS(p *zonefile.Parsed, z *hcloud.Zone, live []hcloud.RRSet, o fileOpts) ([]zonefile.RRSet, []string, error) {
	var out []zonefile.RRSet
	var injected []string
	if o.keepSOA {
		found := false
		for _, rs := range p.RRSets {
			found = found || (rs.Name == "@" && rs.Type == "SOA")
		}
		if !found {
			return nil, nil, errors.New("--keep-soa: the file has no SOA record, and the import requires one (drop --keep-soa to use the zone's current SOA)")
		}
	}
	if o.keepApexNS {
		have := map[string]bool{}
		for _, rs := range p.RRSets {
			if rs.Name == "@" && rs.Type == "NS" {
				for _, v := range rs.Values {
					have[dns.CanonicalName(v)] = true
				}
			}
		}
		var missing []string
		for _, a := range z.AuthoritativeNameservers.Assigned {
			if !have[dns.CanonicalName(a)] {
				missing = append(missing, dns.Fqdn(strings.ToLower(a)))
			}
		}
		if len(missing) > 0 {
			return nil, nil, fmt.Errorf("--keep-apex-ns: the file's apex NS lack the assigned Hetzner nameservers %s, which the import requires (add them to the file, or drop --keep-apex-ns to use the assigned ones)", strings.Join(missing, " "))
		}
	}
	if !o.keepSOA {
		var soa *hcloud.RRSet
		for i := range live {
			if live[i].Name == "@" && live[i].Type == "SOA" {
				soa = &live[i]
			}
		}
		if soa == nil || len(soa.Records) == 0 {
			return nil, nil, errors.New("the zone has no SOA RRSet to keep; use --keep-soa to import the file's SOA")
		}
		ttl := uint32(z.TTL)
		if soa.TTL != nil {
			ttl = uint32(*soa.TTL)
		}
		out = append(out, zonefile.RRSet{Name: "@", Type: "SOA", TTL: ttl, Values: []string{soa.Records[0].Value}})
		injected = append(injected, "@ SOA "+soa.Records[0].Value+" (current Hetzner SOA)")
	}
	if !o.keepApexNS {
		if len(z.AuthoritativeNameservers.Assigned) == 0 {
			return nil, nil, errors.New("the zone has no assigned nameservers; use --keep-apex-ns")
		}
		ttl := uint32(z.TTL)
		for _, l := range live {
			if l.Name == "@" && l.Type == "NS" && l.TTL != nil {
				ttl = uint32(*l.TTL)
			}
		}
		var vals []string
		for _, n := range z.AuthoritativeNameservers.Assigned {
			vals = append(vals, strings.ToLower(strings.TrimSuffix(n, "."))+".")
		}
		out = append(out, zonefile.RRSet{Name: "@", Type: "NS", TTL: ttl, Values: vals})
		injected = append(injected, "@ NS "+strings.Join(vals, " ")+" (assigned Hetzner nameservers)")
	}
	out = append(out, p.RRSets...)
	return out, injected, nil
}

func newZonesProtectCmd(app *App, protect bool) *cobra.Command {
	use, short := "protect <zone>", "Enable delete protection (change_protection delete=true)"
	if !protect {
		use, short = "unprotect <zone>", "Disable delete protection (change_protection delete=false)"
	}
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := zonefile.NormalizeZone(args[0])
			if app.flags.dryRun {
				return app.Output.Print(map[string]any{"dry_run": true, "zone": name, "delete_protection": protect}, nil)
			}
			api, err := app.API(ctx)
			if err != nil {
				return err
			}
			act, err := api.ChangeZoneProtection(ctx, name, protect)
			if err != nil {
				return err
			}
			if err := app.wait(ctx, api, act, "change protection of "+name); err != nil {
				return err
			}
			return app.Output.Print(map[string]any{"zone": name, "delete_protection": protect}, nil)
		},
	}
}
