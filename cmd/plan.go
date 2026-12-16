package cmd

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/nicolasacchi/hdnsctl/internal/hcloud"
	"github.com/nicolasacchi/hdnsctl/internal/plan"
	"github.com/nicolasacchi/hdnsctl/internal/zonefile"
)

type planFlags struct {
	file         string
	prune        bool
	manageApexNS bool
	empty        bool
	detailedExit bool
	fileOpts
}

func addPlanFlags(c *cobra.Command, f *planFlags) {
	c.Flags().StringVarP(&f.file, "file", "f", "", "Desired state: BIND zone file ('-' = stdin)")
	c.Flags().BoolVar(&f.prune, "prune", false, "Delete live RRSets that are not in the file")
	c.Flags().BoolVar(&f.manageApexNS, "manage-apex-ns", false, "Also manage the apex NS RRSet (ignored by default: Hetzner owns it)")
	addFileFlags(c, &f.fileOpts, false)
	c.MarkFlagRequired("file")
}

// computePlan reads the file and the live zone with a read-only client.
func computePlan(ctx context.Context, app *App, zone string, f *planFlags) (*plan.Plan, error) {
	f.fileOpts.manageApexNSFlag = f.manageApexNS
	f.fileOpts.forAPI = true
	desired, err := readZoneFile(app, f.file, zone, f.fileOpts)
	if err != nil {
		return nil, err
	}
	var live plan.Live
	if f.empty {
		live.ZoneTTL = zonefile.DefaultTTL
		if desired.DirectiveTTL != nil {
			live.ZoneTTL = *desired.DirectiveTTL
		}
	} else {
		api, err := app.ReadOnlyAPI(ctx)
		if err != nil {
			return nil, err
		}
		z, err := api.GetZone(ctx, zone)
		if err != nil {
			return nil, err
		}
		rs, err := api.ListRRSets(ctx, zone, "", nil)
		if err != nil {
			return nil, err
		}
		live = plan.Live{ZoneTTL: uint32(z.TTL), RRSets: rs}
	}
	return plan.Compute(zone, desired, live, plan.Options{Prune: f.prune, ManageApexNS: f.manageApexNS})
}

const semanticsHelp = `Comparison is semantic, not textual: names are case-insensitive, record
sets are order-insensitive, TXT compares the concatenated strings (quoting
and 255-byte splitting do not matter), CNAME/MX/NS/SRV targets compare as
lower-case FQDNs, MX by (preference, target). A live RRSet with ttl null is
compared using the zone default TTL. The SOA is always ignored; the apex NS
too unless --manage-apex-ns.

TTL of records without one: the $TTL directive, else the TTL of the
previous record, else --default-ttl (3600). Every created RRSet gets an
explicit TTL.

Checked before any request (the command fails, nothing is sent): TTLs
outside 60..2147483647 and names ending with the zone name (a missing
trailing dot), which the API rejects; and creates that would put a CNAME
next to other data at the same name, including live RRSets kept because
--prune is off (listed as blockers).

TXT keeps the character-strings of the file as written (only strings over
255 bytes are split); a live value with the same data split differently is
reported as a warning, not as a change.`

func newPlanCmd(app *App) *cobra.Command {
	f := &planFlags{}
	c := &cobra.Command{
		Use:   "plan <zone> -f desired.zone",
		Short: "Show the RRSet changes needed to make the zone match a zone file (read-only)",
		Long: `Diff a BIND zone file ($ORIGIN defaults to the zone) against the live
RRSets: create, update values, update TTL, delete (only with --prune).

plan never sends a mutating request: it uses a read-only API client.
--empty compares against an empty zone without calling the API (no token
needed), i.e. what 'zones create --from-file' would create.

` + semanticsHelp,
		Example: `  hdnsctl plan example.com -f example.com.zone
  hdnsctl plan example.com -f example.com.zone --prune --detailed-exitcode
  hdnsctl plan example.com -f export.zone --empty`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			zone := zonefile.NormalizeZone(args[0])
			p, err := computePlan(cmd.Context(), app, zone, f)
			if err != nil {
				return err
			}
			if err := p.Blocked(); err != nil {
				app.Output.PrintFailure(planView{Plan: p}, nil, err, blockerHint)
				return reported(err)
			}
			if err := app.Output.Print(planView{Plan: p}, nil); err != nil {
				return err
			}
			if f.detailedExit && p.HasChanges() {
				return &exitError{code: 2, reported: true}
			}
			return nil
		},
	}
	addPlanFlags(c, f)
	c.Flags().BoolVar(&f.empty, "empty", false, "Plan against an empty zone without calling the API")
	c.Flags().BoolVar(&f.detailedExit, "detailed-exitcode", false, "Exit 2 when there are changes (0 = none)")
	return c
}

const blockerHint = "fix the problems listed under blockers in the file (or use --prune); nothing was sent"

// destructive reports whether applying p can remove data: deletions, or
// updates that drop record values.
func destructive(p *plan.Plan) bool {
	if p.HasDeletes() {
		return true
	}
	for _, c := range p.Changes {
		if c.Kind == plan.Update && len(c.Remove) > 0 {
			return true
		}
	}
	return false
}

func newApplyCmd(app *App) *cobra.Command {
	f := &planFlags{}
	c := &cobra.Command{
		Use:   "apply <zone> -f desired.zone [--prune] [--dry-run] [--yes]",
		Short: "Apply the plan: create/update RRSets (delete only with --prune)",
		Long: `Compute the plan (see 'hdnsctl plan --help') and execute it in the order
delete, update, create. Every mutation waits for its action to finish
(polling with backoff, --wait-timeout); the first failure stops the run.

Live RRSets absent from the file are deleted ONLY with --prune; without
it they are reported as skipped.

Confirmation: with --yes nothing is asked. In an interactive terminal the
plan is shown and confirmed with y/N. In agent mode or without a terminal,
apply refuses without --yes when it would delete RRSets, remove record
values or when --prune is set; purely additive changes (creates, new
values, TTL changes) proceed.

--dry-run shows the plan and sends no mutating request.

` + semanticsHelp,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			zone := zonefile.NormalizeZone(args[0])
			p, err := computePlan(ctx, app, zone, f)
			if err != nil {
				return err
			}
			if err := p.Blocked(); err != nil {
				app.Output.PrintFailure(planView{Plan: p, DryRun: app.flags.dryRun}, nil, err, blockerHint)
				return reported(err)
			}
			if app.flags.dryRun {
				return app.Output.Print(planView{Plan: p, DryRun: true}, nil)
			}
			if !p.HasChanges() {
				return app.Output.Print(planView{Plan: p}, nil)
			}
			needConfirm := f.prune || destructive(p)
			switch {
			case app.flags.yes:
			case app.interactive():
				(planView{Plan: p}).Table(app.err)
				if err := app.confirm("apply changes to "+zone, fmt.Sprintf("Apply %d change(s) to %s?", p.Summary.Create+p.Summary.Update+p.Summary.Delete, zone)); err != nil {
					return err
				}
			case needConfirm:
				if err := app.confirm("apply a plan that deletes or replaces records in "+zone, ""); err != nil {
					return err
				}
			}
			api, err := app.API(ctx)
			if err != nil {
				return err
			}
			res, err := plan.Apply(ctx, api, p, func(s plan.Step) {
				app.Output.Info("%s %s/%s: %s", s.Change.Kind, s.Change.Name, s.Change.Type, s.Status)
			})
			view := applyView{res}
			if err != nil {
				app.Output.PrintFailure(view, nil, err, hcloud.Hint(err))
				return reported(err)
			}
			return app.Output.Print(view, nil)
		},
	}
	addPlanFlags(c, f)
	return c
}
