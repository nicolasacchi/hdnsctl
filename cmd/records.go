package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/nicolasacchi/hdnsctl/internal/hcloud"
	"github.com/nicolasacchi/hdnsctl/internal/plan"
	"github.com/nicolasacchi/hdnsctl/internal/zonefile"
)

func newRecordsCmd(app *App) *cobra.Command {
	c := &cobra.Command{
		Use:     "records",
		Aliases: []string{"record", "rrsets", "rrset"},
		Short:   "Manage RRSets of a zone",
		Long: `Manage RRSets (all records with the same name and type).

Names are relative to the zone with "@" for the apex, as the API wants;
FQDNs are accepted and normalised (www.example.com. -> www).

Values use zone-file presentation format. Convenience rules:
  - a TXT value without quotes is one string: it is quoted, and split into
    255-byte strings only when longer; quoted strings ("a=1" "b=2") are
    kept as separate strings;
  - for CNAME/NS/PTR/MX/SRV targets, "@" is the zone apex, a target with
    a dot but without a trailing dot is taken as fully qualified
    (mail.example.net -> mail.example.net.), a single label is relative to
    the zone (mail -> mail.<zone>.).`,
	}
	c.AddCommand(newRecordsListCmd(app), newRecordsGetCmd(app), newRecordsSetCmd(app),
		newRecordsAddCmd(app), newRecordsRemoveCmd(app), newRecordsDeleteCmd(app))
	return c
}

// rrArgs normalises <zone> <name> <type>.
func rrArgs(args []string) (zone, name, typ string, err error) {
	zone = zonefile.NormalizeZone(args[0])
	name, err = zonefile.RelName(args[1], zone)
	if err != nil {
		return
	}
	typ = strings.ToUpper(args[2])
	if !hcloud.IsSupportedType(typ) {
		err = fmt.Errorf("unsupported type %q (supported: %s)", args[2], strings.Join(hcloud.SupportedTypes, ", "))
	}
	return
}

// qualify applies the target convenience rule to one domain-name field.
func qualify(target string) string {
	if target == "@" || target == "." || strings.HasSuffix(target, ".") || !strings.Contains(target, ".") {
		return target
	}
	return target + "."
}

// userValue turns user input into an API value (see 'records --help').
func userValue(typ, v, zone string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fmt.Errorf("empty value")
	}
	switch typ {
	case "TXT":
		parts, err := zonefile.ParseTXTStrings(v)
		if err != nil {
			return "", err
		}
		return zonefile.FormatTXTStrings(parts), nil
	case "CNAME", "NS", "PTR":
		v = qualify(v)
	case "MX":
		if f := strings.Fields(v); len(f) == 2 {
			v = f[0] + " " + qualify(f[1])
		}
	case "SRV":
		if f := strings.Fields(v); len(f) == 4 {
			v = strings.Join(f[:3], " ") + " " + qualify(f[3])
		}
	}
	return zonefile.NormalizeValue(typ, v, zone)
}

func userValues(typ string, vals []string, zone string) ([]string, error) {
	if len(vals) == 0 {
		return nil, fmt.Errorf("at least one --value is required")
	}
	var out []string
	seen := map[string]bool{}
	for _, v := range vals {
		n, err := userValue(typ, v, zone)
		if err != nil {
			return nil, fmt.Errorf("value %q: %w", v, err)
		}
		k, _ := zonefile.CanonicalValue(typ, n, zone)
		if !seen[k] {
			seen[k] = true
			out = append(out, n)
		}
	}
	return out, nil
}

func toRecords(vals []string) []hcloud.Record {
	out := make([]hcloud.Record, 0, len(vals))
	for _, v := range vals {
		out = append(out, hcloud.Record{Value: v})
	}
	return out
}

func newRecordsListCmd(app *App) *cobra.Command {
	var types []string
	var name string
	c := &cobra.Command{
		Use:   "list <zone>",
		Short: "List RRSets (all pages)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			zone := zonefile.NormalizeZone(args[0])
			api, err := app.API(cmd.Context())
			if err != nil {
				return err
			}
			if name != "" {
				if name, err = zonefile.RelName(name, zone); err != nil {
					return err
				}
			}
			var up []string
			for _, t := range types {
				up = append(up, strings.ToUpper(t))
			}
			rs, err := api.ListRRSets(cmd.Context(), zone, name, up)
			if err != nil {
				return err
			}
			if rs == nil {
				rs = []hcloud.RRSet{}
			}
			return app.Output.Print(rrsetsView(rs), nil)
		},
	}
	c.Flags().StringSliceVar(&types, "type", nil, "Filter by type (repeatable)")
	c.Flags().StringVar(&name, "name", "", "Filter by exact name (@ for the apex)")
	return c
}

func newRecordsGetCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "get <zone> <name> <type>",
		Short: "Show one RRSet",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			zone, name, typ, err := rrArgs(args)
			if err != nil {
				return err
			}
			api, err := app.API(cmd.Context())
			if err != nil {
				return err
			}
			rs, err := api.GetRRSet(cmd.Context(), zone, name, typ)
			if err != nil {
				return err
			}
			return app.Output.Print(rrsetsView{*rs}, nil)
		},
	}
}

type recordChange struct {
	Zone      string   `json:"zone"`
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Actions   []string `json:"actions"`
	Values    []string `json:"values,omitempty"`
	OldValues []string `json:"old_values,omitempty"`
	Removed   []string `json:"removed,omitempty"`
	TTL       *int     `json:"ttl,omitempty"`
	DryRun    bool     `json:"dry_run,omitempty"`
}

// ttlFlag returns the --ttl value when it was given, checked against the
// API range.
func ttlFlag(cmd *cobra.Command, ttl int) (*int, error) {
	if !cmd.Flags().Changed("ttl") {
		return nil, nil
	}
	if err := zonefile.CheckTTL("--ttl", int64(ttl)); err != nil {
		return nil, err
	}
	return hcloud.Ptr(ttl), nil
}

func newRecordsSetCmd(app *App) *cobra.Command {
	var values []string
	var ttl int
	c := &cobra.Command{
		Use:   "set <zone> <name> <type> --value V [--value V2...] [--ttl N]",
		Short: "Make an RRSet hold exactly these values (create, or set_records + change_ttl)",
		Long: `Create the RRSet if it is missing; otherwise replace its records with
set_records when they differ (semantically) and change the TTL with
change_ttl when --ttl differs. Nothing is sent when it already matches.

Replacing records that removes live values is destructive: it needs --yes
or an interactive y/N, and agent mode never implies --yes. The result (and
--dry-run) lists the removed values. Adding values or changing only the TTL
proceeds without confirmation.

An RRSet with more than 50 values is changed with add_records and
remove_records in batches of 50 (the API limit per action).`,
		Example: `  hdnsctl records set example.com www A --value 192.0.2.10 --ttl 300
  hdnsctl records set example.com @ MX --value "10 mx1.example.net" --value "20 mx2.example.net"
  hdnsctl records set example.com @ TXT --value "v=spf1 -all"`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			zone, name, typ, err := rrArgs(args)
			if err != nil {
				return err
			}
			vals, err := userValues(typ, values, zone)
			if err != nil {
				return err
			}
			ttlp, err := ttlFlag(cmd, ttl)
			if err != nil {
				return err
			}
			api, err := app.API(ctx)
			if err != nil {
				return err
			}
			res := recordChange{Zone: zone, Name: name, Type: typ, Values: vals, TTL: ttlp, DryRun: app.flags.dryRun}
			cur, err := api.GetRRSet(ctx, zone, name, typ)
			switch {
			case hcloud.IsNotFound(err):
				res.Actions = append(res.Actions, "create")
				if !app.flags.dryRun {
					_, act, err := api.CreateRRSet(ctx, zone, hcloud.RRSetCreateOpts{Name: name, Type: typ, TTL: ttlp, Records: toRecords(vals)})
					if err != nil {
						return err
					}
					if err := app.wait(ctx, api, act, "create "+name+"/"+typ); err != nil {
						return err
					}
				}
			case err != nil:
				return err
			default:
				wantKeys := map[string]bool{}
				for _, v := range vals {
					k, _ := zonefile.CanonicalValue(typ, v, zone)
					wantKeys[k] = true
				}
				haveKeys := map[string]bool{}
				for _, r := range cur.Records {
					res.OldValues = append(res.OldValues, r.Value)
					k, err := zonefile.CanonicalValue(typ, r.Value, zone)
					if err != nil || !wantKeys[k] {
						res.Removed = append(res.Removed, r.Value) // unparseable live values count as different
						continue
					}
					haveKeys[k] = true
				}
				var added []string
				for _, v := range vals {
					if k, _ := zonefile.CanonicalValue(typ, v, zone); !haveKeys[k] {
						added = append(added, v)
					}
				}
				if len(res.Removed) > 0 || len(added) > 0 {
					res.Actions = append(res.Actions, "set_records")
					if len(vals) > hcloud.MaxRecordsPerAction {
						res.Actions[len(res.Actions)-1] = "add_records + remove_records (more than 50 values)"
					}
					if !app.flags.dryRun {
						if len(res.Removed) > 0 {
							if err := app.confirm("replace the records of "+name+"/"+typ+" in "+zone,
								fmt.Sprintf("Replace %s/%s in %s, removing %d value(s): %s?", name, typ, zone, len(res.Removed), strings.Join(res.Removed, " | "))); err != nil {
								return err
							}
						}
						app.Output.Info("Replacing the records of %s/%s...", name, typ)
						if _, err := plan.ReplaceRecords(ctx, api, zone, name, typ, vals, added, res.Removed, cur.TTL); err != nil {
							return fmt.Errorf("set records of %s/%s: %w", name, typ, err)
						}
					}
				}
				if ttlp != nil && (cur.TTL == nil || *cur.TTL != *ttlp) {
					res.Actions = append(res.Actions, "change_ttl")
					if !app.flags.dryRun {
						act, err := api.ChangeRRSetTTL(ctx, zone, name, typ, ttlp)
						if err != nil {
							return err
						}
						if err := app.wait(ctx, api, act, "change TTL of "+name+"/"+typ); err != nil {
							return err
						}
					}
				}
			}
			if len(res.Actions) == 0 {
				res.Actions = []string{"none (already up to date)"}
			}
			return app.Output.Print(res, nil)
		},
	}
	c.Flags().StringArrayVar(&values, "value", nil, "Record value (repeatable)")
	c.Flags().IntVar(&ttl, "ttl", 0, "TTL in seconds (60..2147483647); unset keeps the current TTL / zone default")
	return c
}

func newRecordsAddCmd(app *App) *cobra.Command {
	var values []string
	var ttl int
	c := &cobra.Command{
		Use:   "add <zone> <name> <type> --value V [--value V2...] [--ttl N]",
		Short: "Add records to an RRSet (created if missing)",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			zone, name, typ, err := rrArgs(args)
			if err != nil {
				return err
			}
			vals, err := userValues(typ, values, zone)
			if err != nil {
				return err
			}
			ttlp, err := ttlFlag(cmd, ttl)
			if err != nil {
				return err
			}
			res := recordChange{Zone: zone, Name: name, Type: typ, Values: vals, TTL: ttlp, Actions: []string{"add_records"}, DryRun: app.flags.dryRun}
			if app.flags.dryRun {
				return app.Output.Print(res, nil)
			}
			api, err := app.API(ctx)
			if err != nil {
				return err
			}
			for _, b := range plan.Batches(vals, hcloud.MaxRecordsPerAction) {
				act, err := api.AddRRSetRecords(ctx, zone, name, typ, ttlp, toRecords(b))
				if err != nil {
					return err
				}
				if err := app.wait(ctx, api, act, "add records to "+name+"/"+typ); err != nil {
					return err
				}
			}
			return app.Output.Print(res, nil)
		},
	}
	c.Flags().StringArrayVar(&values, "value", nil, "Record value (repeatable)")
	c.Flags().IntVar(&ttl, "ttl", 0, "TTL (60..2147483647); must equal the existing TTL if the RRSet has one")
	return c
}

func newRecordsRemoveCmd(app *App) *cobra.Command {
	var values []string
	c := &cobra.Command{
		Use:   "remove <zone> <name> <type> --value V [--value V2...]",
		Short: "Remove records from an RRSet (asks for confirmation)",
		Long: `Remove records from an RRSet. Values are matched semantically against the
live records and the live value strings are sent. The API deletes the
RRSet when no record is left.`,
		Args: cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			zone, name, typ, err := rrArgs(args)
			if err != nil {
				return err
			}
			vals, err := userValues(typ, values, zone)
			if err != nil {
				return err
			}
			api, err := app.API(ctx)
			if err != nil {
				return err
			}
			cur, err := api.GetRRSet(ctx, zone, name, typ)
			if err != nil {
				return err
			}
			liveBy := map[string]string{}
			for _, r := range cur.Records {
				k, err := zonefile.CanonicalValue(typ, r.Value, zone)
				if err != nil {
					k = r.Value
				}
				liveBy[k] = r.Value
			}
			var send []string
			for _, v := range vals {
				k, _ := zonefile.CanonicalValue(typ, v, zone)
				lv, ok := liveBy[k]
				if !ok {
					return fmt.Errorf("value %s is not in %s/%s", v, name, typ)
				}
				send = append(send, lv)
			}
			res := recordChange{Zone: zone, Name: name, Type: typ, Values: send, Actions: []string{"remove_records"}, DryRun: app.flags.dryRun}
			if len(send) == len(cur.Records) {
				res.Actions = []string{"remove_records (removes the whole RRSet)"}
			}
			if app.flags.dryRun {
				return app.Output.Print(res, nil)
			}
			if err := app.confirm("remove records from "+name+"/"+typ, fmt.Sprintf("Remove %d record(s) from %s/%s in %s?", len(send), name, typ, zone)); err != nil {
				return err
			}
			for _, b := range plan.Batches(send, hcloud.MaxRecordsPerAction) {
				act, err := api.RemoveRRSetRecords(ctx, zone, name, typ, toRecords(b))
				if err != nil {
					return err
				}
				if err := app.wait(ctx, api, act, "remove records from "+name+"/"+typ); err != nil {
					return err
				}
			}
			return app.Output.Print(res, nil)
		},
	}
	c.Flags().StringArrayVar(&values, "value", nil, "Record value to remove (repeatable)")
	return c
}

func newRecordsDeleteCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <zone> <name> <type>",
		Short: "Delete an RRSet (asks for confirmation)",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			zone, name, typ, err := rrArgs(args)
			if err != nil {
				return err
			}
			api, err := app.API(ctx)
			if err != nil {
				return err
			}
			cur, err := api.GetRRSet(ctx, zone, name, typ)
			if err != nil {
				return err
			}
			res := recordChange{Zone: zone, Name: name, Type: typ, Actions: []string{"delete"}, DryRun: app.flags.dryRun}
			for _, r := range cur.Records {
				res.Values = append(res.Values, r.Value)
			}
			if app.flags.dryRun {
				return app.Output.Print(res, nil)
			}
			if err := app.confirm("delete "+name+"/"+typ, fmt.Sprintf("Delete %s/%s (%d record(s)) in %s?", name, typ, len(cur.Records), zone)); err != nil {
				return err
			}
			act, err := api.DeleteRRSet(ctx, zone, name, typ)
			if err != nil {
				return err
			}
			if err := app.wait(ctx, api, act, "delete "+name+"/"+typ); err != nil {
				return err
			}
			return app.Output.Print(res, nil)
		},
	}
}
