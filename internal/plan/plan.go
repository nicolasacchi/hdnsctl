// Package plan computes and applies the difference between a desired zone
// file and the live RRSets of a Hetzner zone.
package plan

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/nicolasacchi/hdnsctl/internal/hcloud"
	"github.com/nicolasacchi/hdnsctl/internal/zonefile"
)

// Kind is the kind of change.
type Kind string

// Change kinds. Execution order is delete, update, create.
const (
	Delete     Kind = "delete"
	Update     Kind = "update"
	Create     Kind = "create"
	SkipDelete Kind = "skip-delete" // live RRSet absent from the file, kept because --prune is off
)

func order(k Kind) int {
	switch k {
	case Delete:
		return 0
	case Update:
		return 1
	case Create:
		return 2
	}
	return 3
}

// Change is one RRSet-level change.
type Change struct {
	Kind          Kind     `json:"action" yaml:"action"`
	Name          string   `json:"name" yaml:"name"`
	Type          string   `json:"type" yaml:"type"`
	TTL           *uint32  `json:"ttl,omitempty" yaml:"ttl,omitempty"`
	OldTTL        *uint32  `json:"old_ttl,omitempty" yaml:"old_ttl,omitempty"`
	OldTTLDefault bool     `json:"old_ttl_is_zone_default,omitempty" yaml:"old_ttl_is_zone_default,omitempty"`
	Values        []string `json:"values,omitempty" yaml:"values,omitempty"`
	OldValues     []string `json:"old_values,omitempty" yaml:"old_values,omitempty"`
	Add           []string `json:"add,omitempty" yaml:"add,omitempty"`
	Remove        []string `json:"remove,omitempty" yaml:"remove,omitempty"`
	ValuesChanged bool     `json:"values_changed,omitempty" yaml:"values_changed,omitempty"`
	TTLChanged    bool     `json:"ttl_changed,omitempty" yaml:"ttl_changed,omitempty"`
	Protected     bool     `json:"protected,omitempty" yaml:"protected,omitempty"`
}

// Key returns "name/TYPE".
func (c Change) Key() string { return c.Name + "/" + c.Type }

// Summary counts changes.
type Summary struct {
	Create         int `json:"create" yaml:"create"`
	Update         int `json:"update" yaml:"update"`
	Delete         int `json:"delete" yaml:"delete"`
	SkippedDeletes int `json:"skipped_deletes" yaml:"skipped_deletes"`
	Unchanged      int `json:"unchanged" yaml:"unchanged"`
}

// Plan is the full diff.
type Plan struct {
	Zone        string             `json:"zone" yaml:"zone"`
	Prune       bool               `json:"prune" yaml:"prune"`
	ZoneTTL     uint32             `json:"zone_default_ttl" yaml:"zone_default_ttl"`
	Changes     []Change           `json:"changes" yaml:"changes"`
	Summary     Summary            `json:"summary" yaml:"summary"`
	Ignored     []zonefile.Dropped `json:"ignored,omitempty" yaml:"ignored,omitempty"`
	IgnoredLive []string           `json:"ignored_live,omitempty" yaml:"ignored_live,omitempty"`
	Unsupported []zonefile.Dropped `json:"unsupported,omitempty" yaml:"unsupported,omitempty"`
	Warnings    []string           `json:"warnings,omitempty" yaml:"warnings,omitempty"`
	// Blockers are problems that would make the API reject a step of the
	// plan; apply refuses to start while there are any.
	Blockers []string `json:"blockers,omitempty" yaml:"blockers,omitempty"`
}

// Blocked returns an error describing the blockers, or nil.
func (p *Plan) Blocked() error {
	if len(p.Blockers) == 0 {
		return nil
	}
	return fmt.Errorf("the plan for %s cannot be applied (%d problem(s)): %s", p.Zone, len(p.Blockers), strings.Join(p.Blockers, "; "))
}

// HasChanges reports whether applying the plan would mutate anything.
func (p *Plan) HasChanges() bool {
	return p.Summary.Create+p.Summary.Update+p.Summary.Delete > 0
}

// HasDeletes reports whether the plan deletes RRSets.
func (p *Plan) HasDeletes() bool { return p.Summary.Delete > 0 }

// OnlyCreates reports whether every change is a creation (purely additive).
func (p *Plan) OnlyCreates() bool {
	return p.Summary.Update == 0 && p.Summary.Delete == 0
}

// Options controls Compute.
type Options struct {
	// Prune deletes live RRSets that are absent from the desired file.
	Prune bool
	// ManageApexNS includes apex NS in the comparison (off by default:
	// Hetzner owns them). The desired file must then have been parsed with
	// KeepApexNS.
	ManageApexNS bool
}

// Live is the live state of a zone.
type Live struct {
	ZoneTTL uint32
	RRSets  []hcloud.RRSet
}

// EffectiveTTL is the TTL a live RRSet is served with: its own TTL, or the
// zone default when null (spec: "If not set, the Zone's Default TTL is used").
func EffectiveTTL(rs hcloud.RRSet, zoneTTL uint32) (uint32, bool) {
	if rs.TTL == nil {
		return zoneTTL, true
	}
	return uint32(*rs.TTL), false
}

func values(rs hcloud.RRSet) []string {
	out := make([]string, 0, len(rs.Records))
	for _, r := range rs.Records {
		out = append(out, r.Value)
	}
	return out
}

// Ignore reports whether a live/desired RRSet is outside the managed set:
// SOA always, apex NS unless manageApexNS.
func Ignore(name, typ string, manageApexNS bool) bool {
	if typ == "SOA" {
		return true
	}
	return typ == "NS" && name == "@" && !manageApexNS
}

// Compute diffs desired against live. Comparison is semantic: names are
// case-insensitive (both sides are normalised to lower-case API names),
// record sets are order-insensitive, TXT compares concatenated strings, and
// domain-name targets compare as lower-case FQDNs.
func Compute(zone string, desired *zonefile.Parsed, live Live, opts Options) (*Plan, error) {
	zone = zonefile.NormalizeZone(zone)
	if err := desired.CheckAPI(); err != nil {
		return nil, err
	}
	p := &Plan{Zone: zone, Prune: opts.Prune, ZoneTTL: live.ZoneTTL,
		Ignored: desired.Dropped, Unsupported: desired.Unsupported, Warnings: append([]string(nil), desired.Warnings...)}

	liveBy := map[string]hcloud.RRSet{}
	for _, rs := range live.RRSets {
		key := strings.ToLower(rs.Name) + "/" + strings.ToUpper(rs.Type)
		if Ignore(strings.ToLower(rs.Name), strings.ToUpper(rs.Type), opts.ManageApexNS) {
			p.IgnoredLive = append(p.IgnoredLive, key)
			continue
		}
		liveBy[key] = rs
	}
	seen := map[string]bool{}

	for _, d := range desired.RRSets {
		if Ignore(d.Name, d.Type, opts.ManageApexNS) {
			continue
		}
		key := d.Key()
		seen[key] = true
		ttl := d.TTL
		l, ok := liveBy[key]
		if !ok {
			p.Changes = append(p.Changes, Change{Kind: Create, Name: d.Name, Type: d.Type, TTL: &ttl, Values: d.Values})
			continue
		}
		want, err := zonefile.CanonicalSet(d.Type, d.Values, zone)
		if err != nil {
			return nil, fmt.Errorf("desired %s: %w", key, err)
		}
		lv := values(l)
		var have []string
		liveKey := map[string]string{}
		for _, v := range lv {
			k, err := zonefile.CanonicalValue(l.Type, v, zone)
			if err != nil {
				p.Warnings = append(p.Warnings, fmt.Sprintf("live %s value %q not parseable (%v); treated as different", key, v, err))
				k = "\x00unparseable:" + v
			}
			liveKey[k] = v
			have = append(have, k)
		}
		sort.Strings(have)
		have = dedupe(have)

		c := Change{Kind: Update, Name: d.Name, Type: d.Type, TTL: &ttl, Values: d.Values, OldValues: lv, Protected: l.Protection.Change}
		if !zonefile.EqualSets(want, have) {
			c.ValuesChanged = true
			wantSet := map[string]bool{}
			for i, v := range d.Values {
				k, _ := zonefile.CanonicalValue(d.Type, v, zone)
				wantSet[k] = true
				if _, ok := liveKey[k]; !ok {
					c.Add = append(c.Add, d.Values[i])
				}
			}
			for k, v := range liveKey {
				if !wantSet[k] {
					c.Remove = append(c.Remove, v)
				}
			}
			sort.Strings(c.Remove)
		}
		// TTLs compare by effective value: a live RRSet with ttl null that
		// is served with the zone default equal to the desired TTL is not a
		// change.
		eff, isDefault := EffectiveTTL(l, live.ZoneTTL)
		if eff != ttl {
			c.TTLChanged = true
		}
		old := eff
		c.OldTTL = &old
		c.OldTTLDefault = isDefault
		if c.ValuesChanged || c.TTLChanged {
			p.Changes = append(p.Changes, c)
		} else {
			p.Summary.Unchanged++
		}
		if !c.ValuesChanged && d.Type == "TXT" && !sameTXTLayout(d.Values, lv) {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s: the live TXT data equals the file but is split into different character-strings; TXT is compared by concatenated data, so this is not a change", key))
		}
	}

	var extra []string
	for key := range liveBy {
		if !seen[key] {
			extra = append(extra, key)
		}
	}
	sort.Strings(extra)
	for _, key := range extra {
		l := liveBy[key]
		eff, isDefault := EffectiveTTL(l, live.ZoneTTL)
		kind := SkipDelete
		if opts.Prune {
			kind = Delete
		}
		p.Changes = append(p.Changes, Change{Kind: kind, Name: strings.ToLower(l.Name), Type: strings.ToUpper(l.Type),
			OldTTL: &eff, OldTTLDefault: isDefault, OldValues: values(l), Remove: values(l), Protected: l.Protection.Change})
	}

	p.Blockers = append(p.Blockers, cnameConflicts(desired, p, liveBy, opts)...)

	sort.SliceStable(p.Changes, func(i, j int) bool {
		a, b := p.Changes[i], p.Changes[j]
		if order(a.Kind) != order(b.Kind) {
			return order(a.Kind) < order(b.Kind)
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Type < b.Type
	})
	for _, c := range p.Changes {
		switch c.Kind {
		case Create:
			p.Summary.Create++
		case Update:
			p.Summary.Update++
		case Delete:
			p.Summary.Delete++
		case SkipDelete:
			p.Summary.SkippedDeletes++
		}
		if c.Protected && c.Kind != SkipDelete {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s is change-protected; the API will refuse to modify it", c.Key()))
		}
	}
	return p, nil
}

// sameTXTLayout reports whether two TXT value sets have the same
// character-string layouts.
func sameTXTLayout(a, b []string) bool {
	layouts := func(vals []string) []string {
		var out []string
		for _, v := range vals {
			l, err := zonefile.TXTLayout(v)
			if err != nil {
				l = "\x00unparseable:" + v
			}
			out = append(out, l)
		}
		sort.Strings(out)
		return dedupe(out)
	}
	return zonefile.EqualSets(layouts(a), layouts(b))
}

// cnameConflicts finds names that would hold a CNAME next to other data
// after the plan ran (RFC 1034 3.6.2, RFC 2181 10.1): the desired RRSets
// plus the live RRSets the plan keeps (skip-delete without --prune, and the
// SOA/apex NS it never touches). A conflict that a create of the plan would
// introduce is a blocker: the API refuses that create after earlier steps
// already ran.
func cnameConflicts(desired *zonefile.Parsed, p *Plan, liveBy map[string]hcloud.RRSet, opts Options) []string {
	final := map[string]map[string]bool{}
	add := func(name, typ string) {
		if final[name] == nil {
			final[name] = map[string]bool{}
		}
		final[name][typ] = true
	}
	for _, d := range desired.RRSets {
		if !Ignore(d.Name, d.Type, opts.ManageApexNS) {
			add(d.Name, d.Type)
		}
	}
	created := map[string]bool{}
	for _, c := range p.Changes {
		switch c.Kind {
		case SkipDelete:
			add(c.Name, c.Type)
		case Create:
			created[c.Name] = true
		}
	}
	for _, key := range p.IgnoredLive {
		if i := strings.LastIndex(key, "/"); i > 0 {
			add(key[:i], key[i+1:])
		}
	}
	var names []string
	for n, types := range final {
		if types["CNAME"] && len(types) > 1 && created[n] {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		var others []string
		for t := range final[n] {
			if t != "CNAME" {
				others = append(others, t)
			}
		}
		sort.Strings(others)
		msg := fmt.Sprintf("%s would have a CNAME next to %s (a CNAME cannot coexist with other data)", n, strings.Join(others, ", "))
		kept := false
		for _, t := range others {
			_, isLive := liveBy[n+"/"+t]
			kept = kept || isLive
		}
		if kept && !opts.Prune {
			msg += "; add the conflicting RRSets to the file or delete them (--prune)"
		}
		out = append(out, msg)
	}
	return out
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// API is the subset of the client used by Apply.
type API interface {
	CreateRRSet(ctx context.Context, zone string, opts hcloud.RRSetCreateOpts) (*hcloud.RRSet, *hcloud.Action, error)
	SetRRSetRecords(ctx context.Context, zone, name, typ string, records []hcloud.Record) (*hcloud.Action, error)
	AddRRSetRecords(ctx context.Context, zone, name, typ string, ttl *int, records []hcloud.Record) (*hcloud.Action, error)
	RemoveRRSetRecords(ctx context.Context, zone, name, typ string, records []hcloud.Record) (*hcloud.Action, error)
	ChangeRRSetTTL(ctx context.Context, zone, name, typ string, ttl *int) (*hcloud.Action, error)
	DeleteRRSet(ctx context.Context, zone, name, typ string) (*hcloud.Action, error)
	WaitForAction(ctx context.Context, a *hcloud.Action) (*hcloud.Action, error)
}

// Step is the outcome of one change.
type Step struct {
	Change  Change  `json:"change" yaml:"change"`
	Status  string  `json:"status" yaml:"status"` // done, skipped, failed, not-run
	Actions []int64 `json:"actions,omitempty" yaml:"actions,omitempty"`
	Error   string  `json:"error,omitempty" yaml:"error,omitempty"`
}

// Result is the outcome of Apply.
type Result struct {
	Zone  string `json:"zone" yaml:"zone"`
	Steps []Step `json:"steps" yaml:"steps"`
	Done  int    `json:"done" yaml:"done"`
	Fail  int    `json:"failed" yaml:"failed"`
}

func records(vals []string) []hcloud.Record {
	out := make([]hcloud.Record, 0, len(vals))
	for _, v := range vals {
		out = append(out, hcloud.Record{Value: v})
	}
	return out
}

// Apply executes the plan in order (delete, update, create), waiting for
// every action. It stops at the first failure; later steps are reported as
// not-run. progress, if set, is called after each step.
func Apply(ctx context.Context, api API, p *Plan, progress func(Step)) (*Result, error) {
	res := &Result{Zone: p.Zone}
	var firstErr error
	for _, c := range p.Changes {
		st := Step{Change: c}
		if firstErr != nil {
			if c.Kind != SkipDelete {
				st.Status = "not-run"
				res.Steps = append(res.Steps, st)
			}
			continue
		}
		var err error
		switch c.Kind {
		case SkipDelete:
			st.Status = "skipped"
		case Create:
			var a *hcloud.Action
			opts := hcloud.RRSetCreateOpts{Name: c.Name, Type: c.Type, Records: records(c.Values)}
			if c.TTL != nil {
				opts.TTL = hcloud.Ptr(int(*c.TTL))
			}
			_, a, err = api.CreateRRSet(ctx, p.Zone, opts)
			err = wait(ctx, api, a, err, &st)
		case Update:
			if c.ValuesChanged {
				var liveTTL *int
				if c.OldTTL != nil && !c.OldTTLDefault {
					liveTTL = hcloud.Ptr(int(*c.OldTTL))
				}
				var ids []int64
				ids, err = ReplaceRecords(ctx, api, p.Zone, c.Name, c.Type, c.Values, c.Add, c.Remove, liveTTL)
				st.Actions = append(st.Actions, ids...)
			}
			if err == nil && c.TTLChanged && c.TTL != nil {
				a, e := api.ChangeRRSetTTL(ctx, p.Zone, c.Name, c.Type, hcloud.Ptr(int(*c.TTL)))
				err = wait(ctx, api, a, e, &st)
			}
		case Delete:
			a, e := api.DeleteRRSet(ctx, p.Zone, c.Name, c.Type)
			err = wait(ctx, api, a, e, &st)
		}
		if st.Status == "" {
			if err != nil {
				st.Status = "failed"
				st.Error = err.Error()
				res.Fail++
				firstErr = fmt.Errorf("%s %s: %w", c.Kind, c.Key(), err)
			} else {
				st.Status = "done"
				res.Done++
			}
		}
		res.Steps = append(res.Steps, st)
		if progress != nil {
			progress(st)
		}
	}
	return res, firstErr
}

// ReplaceRecords makes an existing RRSet hold exactly values. Up to 50
// values it is one set_records call. set_records, add_records and
// remove_records accept at most 50 records ("maxItems": 50), so a larger
// RRSet is changed with add_records for the new values, then
// remove_records for the old ones, in batches of 50 (adding first: the
// RRSet is never empty). liveTTL is the RRSet's own TTL (nil = zone
// default); add_records requires it to match. It returns the action IDs.
func ReplaceRecords(ctx context.Context, api API, zone, name, typ string, values, add, remove []string, liveTTL *int) ([]int64, error) {
	var ids []int64
	run := func(a *hcloud.Action, err error) error {
		if err != nil {
			return err
		}
		if a == nil {
			return nil
		}
		ids = append(ids, a.ID)
		_, err = api.WaitForAction(ctx, a)
		return err
	}
	if len(values) <= hcloud.MaxRecordsPerAction {
		a, err := api.SetRRSetRecords(ctx, zone, name, typ, records(values))
		return ids, run(a, err)
	}
	for _, b := range Batches(add, hcloud.MaxRecordsPerAction) {
		a, err := api.AddRRSetRecords(ctx, zone, name, typ, liveTTL, records(b))
		if err := run(a, err); err != nil {
			return ids, err
		}
	}
	for _, b := range Batches(remove, hcloud.MaxRecordsPerAction) {
		a, err := api.RemoveRRSetRecords(ctx, zone, name, typ, records(b))
		if err := run(a, err); err != nil {
			return ids, err
		}
	}
	return ids, nil
}

// Batches splits values into slices of at most n.
func Batches(values []string, n int) [][]string {
	var out [][]string
	for len(values) > n {
		out = append(out, values[:n])
		values = values[n:]
	}
	if len(values) > 0 {
		out = append(out, values)
	}
	return out
}

func wait(ctx context.Context, api API, a *hcloud.Action, err error, st *Step) error {
	if err != nil {
		return err
	}
	if a == nil {
		return nil
	}
	st.Actions = append(st.Actions, a.ID)
	_, err = api.WaitForAction(ctx, a)
	return err
}
