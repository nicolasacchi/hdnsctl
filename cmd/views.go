package cmd

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/nicolasacchi/hdnsctl/internal/dnsq"
	"github.com/nicolasacchi/hdnsctl/internal/hcloud"
	"github.com/nicolasacchi/hdnsctl/internal/plan"
	"github.com/nicolasacchi/hdnsctl/internal/zonefile"
)

func tw(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 0, 2, ' ', 0) }

func ttlString(t *uint32) string {
	if t == nil {
		return "-"
	}
	return fmt.Sprintf("%d", *t)
}

// zoneView renders one zone as key/value lines.
type zoneView struct{ *hcloud.Zone }

func (z zoneView) Table(w io.Writer) error {
	t := tw(w)
	fmt.Fprintf(t, "ID:\t%d\n", z.ID)
	fmt.Fprintf(t, "Name:\t%s\n", z.Name)
	fmt.Fprintf(t, "Mode:\t%s\n", z.Mode)
	fmt.Fprintf(t, "Status:\t%s\n", z.Status)
	fmt.Fprintf(t, "Default TTL:\t%d\n", z.TTL)
	fmt.Fprintf(t, "Records:\t%d\n", z.RecordCount)
	fmt.Fprintf(t, "Registrar:\t%s\n", z.Registrar)
	fmt.Fprintf(t, "Delete protection:\t%v\n", z.Protection.Delete)
	fmt.Fprintf(t, "Created:\t%s\n", z.Created)
	fmt.Fprintf(t, "Assigned NS:\t%s\n", strings.Join(z.AuthoritativeNameservers.Assigned, " "))
	fmt.Fprintf(t, "Delegated NS:\t%s\n", strings.Join(z.AuthoritativeNameservers.Delegated, " "))
	fmt.Fprintf(t, "Delegation status:\t%s\n", z.AuthoritativeNameservers.DelegationStatus)
	return t.Flush()
}

// nameserversView is the output of zones nameservers.
type nameserversView struct {
	Zone                string   `json:"zone"`
	Assigned            []string `json:"assigned"`
	Delegated           []string `json:"delegated"`
	DelegationStatus    string   `json:"delegation_status,omitempty"`
	DelegationLastCheck *string  `json:"delegation_last_check"`
}

func (v nameserversView) Table(w io.Writer) error {
	fmt.Fprintf(w, "Assigned Hetzner nameservers for %s (set these at the registrar):\n", v.Zone)
	for _, n := range v.Assigned {
		fmt.Fprintf(w, "  %s\n", strings.TrimSuffix(n, "."))
	}
	fmt.Fprintf(w, "Currently delegated (seen by Hetzner): %s\n", orDash(strings.Join(v.Delegated, " ")))
	fmt.Fprintf(w, "Delegation status: %s\n", orDash(v.DelegationStatus))
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// recordRow is one record of records list in table form.
type recordRow struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	TTL       string `json:"ttl"`
	Value     string `json:"value"`
	Protected bool   `json:"protected"`
}

type rrsetsView []hcloud.RRSet

func (v rrsetsView) Table(w io.Writer) error {
	if len(v) == 0 {
		fmt.Fprintln(w, "No RRSets.")
		return nil
	}
	t := tw(w)
	fmt.Fprintln(t, "NAME\tTYPE\tTTL\tVALUE\tPROTECTED")
	for _, rs := range v {
		ttl := "zone default"
		if rs.TTL != nil {
			ttl = fmt.Sprintf("%d", *rs.TTL)
		}
		for i, r := range rs.Records {
			name, typ, tt := rs.Name, rs.Type, ttl
			if i > 0 {
				name, typ, tt = "", "", ""
			}
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%v\n", name, typ, tt, r.Value, rs.Protection.Change)
		}
	}
	return t.Flush()
}

// planView renders a plan.
type planView struct {
	*plan.Plan
	DryRun bool `json:"dry_run,omitempty"`
}

func (v planView) Table(w io.Writer) error {
	p := v.Plan
	if len(p.Ignored) > 0 {
		fmt.Fprintln(w, "Ignored from the file:")
		for _, d := range p.Ignored {
			fmt.Fprintf(w, "  %s/%s (%d record(s)): %s\n", d.Name, d.Type, len(d.Values), d.Reason)
		}
	}
	if len(p.Unsupported) > 0 {
		fmt.Fprintln(w, "Unsupported (skipped):")
		for _, d := range p.Unsupported {
			fmt.Fprintf(w, "  %s/%s: %s\n", d.Name, d.Type, d.Reason)
		}
	}
	for _, warn := range p.Warnings {
		fmt.Fprintf(w, "Warning: %s\n", warn)
	}
	for _, b := range p.Blockers {
		fmt.Fprintf(w, "Blocker: %s\n", b)
	}
	if len(p.Changes) == 0 {
		fmt.Fprintf(w, "No changes: zone %s matches the file (%d RRSets unchanged).\n", p.Zone, p.Summary.Unchanged)
		return nil
	}
	fmt.Fprintf(w, "Plan for zone %s:\n", p.Zone)
	for _, c := range p.Changes {
		switch c.Kind {
		case plan.Create:
			fmt.Fprintf(w, "+ create %s/%s ttl %s\n", c.Name, c.Type, ttlString(c.TTL))
			for _, val := range c.Values {
				fmt.Fprintf(w, "    + %s\n", val)
			}
		case plan.Update:
			fmt.Fprintf(w, "~ update %s/%s", c.Name, c.Type)
			if c.TTLChanged {
				old := ttlString(c.OldTTL)
				if c.OldTTLDefault {
					old += " (zone default)"
				}
				fmt.Fprintf(w, " ttl %s -> %s", old, ttlString(c.TTL))
			}
			fmt.Fprintln(w)
			for _, val := range c.Remove {
				fmt.Fprintf(w, "    - %s\n", val)
			}
			for _, val := range c.Add {
				fmt.Fprintf(w, "    + %s\n", val)
			}
		case plan.Delete:
			fmt.Fprintf(w, "- delete %s/%s\n", c.Name, c.Type)
			for _, val := range c.OldValues {
				fmt.Fprintf(w, "    - %s\n", val)
			}
		case plan.SkipDelete:
			fmt.Fprintf(w, "! keep   %s/%s (not in file; use --prune to delete)\n", c.Name, c.Type)
		}
	}
	s := p.Summary
	fmt.Fprintf(w, "\nSummary: %d to create, %d to update, %d to delete, %d deletions skipped (no --prune), %d unchanged.\n",
		s.Create, s.Update, s.Delete, s.SkippedDeletes, s.Unchanged)
	if v.DryRun {
		fmt.Fprintln(w, "Dry run: nothing was changed.")
	}
	return nil
}

// applyView renders an apply result.
type applyView struct {
	*plan.Result
}

func (v applyView) Table(w io.Writer) error {
	t := tw(w)
	fmt.Fprintln(t, "STATUS\tACTION\tRRSET\tDETAIL")
	for _, s := range v.Steps {
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", s.Status, s.Change.Kind, s.Change.Key(), s.Error)
	}
	t.Flush()
	fmt.Fprintf(w, "%d change(s) applied, %d failed.\n", v.Done, v.Fail)
	return nil
}

// verifyView renders a verification report.
type verifyView struct {
	Zone    string               `json:"zone"`
	Servers []*dnsq.ServerReport `json:"servers"`
	OK      int                  `json:"ok"`
	Failed  int                  `json:"failed"`
	Skipped []zonefile.Dropped   `json:"skipped,omitempty"`
}

func (v verifyView) Table(w io.Writer) error {
	for _, d := range v.Skipped {
		fmt.Fprintf(w, "Not checked: %s/%s (%s)\n", d.Name, d.Type, d.Reason)
	}
	for _, s := range v.Servers {
		fmt.Fprintf(w, "Server %s (%s): %d ok, %d failed", s.Server, orDash(s.Address), s.OK, s.Failed)
		if s.BelowCut > 0 {
			fmt.Fprintf(w, ", %d below a zone cut (not checked)", s.BelowCut)
		}
		fmt.Fprintln(w)
		if s.ErrorMsg != "" {
			fmt.Fprintf(w, "  error: %s\n", s.ErrorMsg)
			continue
		}
		t := tw(w)
		fmt.Fprintln(t, "  STATUS\tNAME\tTYPE\tTTL\tDETAIL")
		for _, c := range s.Checks {
			ttl := fmt.Sprintf("%d", c.WantTTL)
			if c.GotTTL != nil && *c.GotTTL != c.WantTTL {
				ttl = fmt.Sprintf("%d (want %d)", *c.GotTTL, c.WantTTL)
			}
			fmt.Fprintf(t, "  %s\t%s\t%s\t%s\t%s\n", c.Status, c.Name, c.Type, ttl, c.Detail)
		}
		t.Flush()
		for _, c := range s.Checks {
			for _, m := range c.Missing {
				fmt.Fprintf(w, "    missing %s/%s: %s\n", c.Name, c.Type, m)
			}
			for _, e := range c.Extra {
				fmt.Fprintf(w, "    extra   %s/%s: %s\n", c.Name, c.Type, e)
			}
		}
	}
	fmt.Fprintf(w, "Total: %d ok, %d failed across %d server(s).\n", v.OK, v.Failed, len(v.Servers))
	return nil
}

// delegationView renders a delegation report.
type delegationView struct {
	*dnsq.Delegation
	ExpectHetzner bool     `json:"expect_hetzner,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`
}

func (v delegationView) Table(w io.Writer) error {
	d := v.Delegation
	fmt.Fprintf(w, "Domain:        %s\n", d.Domain)
	fmt.Fprintf(w, "Parent zone:   %s (asked %s at %s, RD=0)\n", d.Parent, d.ParentServer, d.ParentAddress)
	if !d.Registered {
		fmt.Fprintln(w, "Delegation:    none (the parent answered NXDOMAIN or no NS: domain not registered?)")
		return nil
	}
	t := tw(w)
	fmt.Fprintln(t, "NAMESERVER\tHETZNER\tAUTHORITATIVE\tSOA SERIAL\tADDRESSES\tNOTE")
	for _, n := range d.Nameservers {
		serial := "-"
		if n.SOASerial != 0 {
			serial = fmt.Sprintf("%d", n.SOASerial)
		}
		addrs := append([]string(nil), n.Addresses...)
		sort.Strings(addrs)
		note := n.Error
		if n.Glue {
			note = strings.TrimSpace("glue " + note)
		}
		fmt.Fprintf(t, "%s\t%v\t%v\t%s\t%s\t%s\n", strings.TrimSuffix(n.Host, "."), n.Hetzner, n.Authoritative, serial, strings.Join(addrs, " "), note)
	}
	t.Flush()
	fmt.Fprintf(w, "Delegated to Hetzner: %v\n", d.Hetzner)
	fmt.Fprintf(w, "All NS authoritative: %v\n", d.AllAuthoritative)
	switch d.DSStatus {
	case dnsq.DSPresent:
		fmt.Fprintf(w, "DS at parent:         %s (DNSSEC-signed delegation)\n", dsSummary(d))
		for _, ds := range d.DS {
			fmt.Fprintf(w, "  %d %d %d %s\n", ds.KeyTag, ds.Algorithm, ds.DigestType, ds.Digest)
		}
	case dnsq.DSAbsent:
		fmt.Fprintln(w, "DS at parent:         none (delegation not DNSSEC-signed)")
	case dnsq.DSUnknown:
		fmt.Fprintf(w, "DS at parent:         unknown (%s)\n", d.DSError)
	}
	return nil
}
