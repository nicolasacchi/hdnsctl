package dnsq

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/miekg/dns"

	"github.com/nicolasacchi/hdnsctl/internal/zonefile"
)

// Verify statuses.
const (
	StatusOK               = "ok"
	StatusMismatch         = "mismatch"
	StatusMissing          = "missing"
	StatusNotAuthoritative = "not-authoritative"
	StatusError            = "error"
	// StatusBelowCut: the name is at or below an in-zone delegation (NS at
	// a non-apex name), so a standard server answers with a referral
	// (AA=0, RFC 1034 4.3.2) and the data is served by the child zone.
	// Reported, not counted as a failure.
	StatusBelowCut = "below-zone-cut"
)

// RRSetCheck is the result for one desired RRSet at one server.
type RRSetCheck struct {
	Name    string   `json:"name" yaml:"name"`
	Type    string   `json:"type" yaml:"type"`
	Status  string   `json:"status" yaml:"status"`
	WantTTL uint32   `json:"want_ttl" yaml:"want_ttl"`
	GotTTL  *uint32  `json:"got_ttl,omitempty" yaml:"got_ttl,omitempty"`
	Want    []string `json:"want" yaml:"want"`
	Got     []string `json:"got,omitempty" yaml:"got,omitempty"`
	Missing []string `json:"missing,omitempty" yaml:"missing,omitempty"`
	Extra   []string `json:"extra,omitempty" yaml:"extra,omitempty"`
	Detail  string   `json:"detail,omitempty" yaml:"detail,omitempty"`
}

// ServerReport is the verification of one server.
type ServerReport struct {
	Server   string       `json:"server" yaml:"server"`
	Address  string       `json:"address" yaml:"address"`
	OK       int          `json:"ok" yaml:"ok"`
	Failed   int          `json:"failed" yaml:"failed"`
	BelowCut int          `json:"below_zone_cut,omitempty" yaml:"below_zone_cut,omitempty"`
	Checks   []RRSetCheck `json:"checks" yaml:"checks"`
	ErrorMsg string       `json:"error,omitempty" yaml:"error,omitempty"`
}

// VerifyOptions controls Verify.
type VerifyOptions struct {
	IgnoreTTL bool
}

// Verify queries every desired RRSet at server with RD=0 and compares the
// answer with the same semantic rules as plan (order-insensitive sets,
// TXT by concatenated strings, names as lower-case FQDNs) plus the TTL.
func (c *Client) Verify(ctx context.Context, server, zone string, rrsets []zonefile.RRSet, opts VerifyOptions) *ServerReport {
	rep := &ServerReport{Server: server}
	addr, err := c.ServerAddr(ctx, server)
	if err != nil {
		rep.ErrorMsg = err.Error()
		rep.Failed = len(rrsets)
		for _, rs := range rrsets {
			rep.Checks = append(rep.Checks, RRSetCheck{Name: rs.Name, Type: rs.Type, Status: StatusError, WantTTL: rs.TTL, Want: rs.Values, Detail: err.Error()})
		}
		return rep
	}
	rep.Address = addr
	rep.Checks = make([]RRSetCheck, len(rrsets))
	parallel(len(rrsets), c.concurrency(), func(i int) {
		rep.Checks[i] = c.checkRRSet(ctx, addr, zone, rrsets[i], opts)
	})
	for _, ch := range rep.Checks {
		switch ch.Status {
		case StatusOK:
			rep.OK++
		case StatusBelowCut:
			rep.BelowCut++
		default:
			rep.Failed++
		}
	}
	return rep
}

// referralCut returns the owner of the delegation a referral answer points
// to when msg is a referral to a child zone inside zone that covers fqdn:
// no answer, NS records in the authority section owned by a non-apex name
// of the zone at or above fqdn.
func referralCut(msg *dns.Msg, fqdn, zone string) string {
	if msg.Rcode != dns.RcodeSuccess || len(msg.Answer) > 0 {
		return ""
	}
	apex := dns.Fqdn(zone)
	for _, rr := range msg.Ns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		owner := dns.CanonicalName(ns.Hdr.Name)
		if owner != apex && dns.IsSubDomain(apex, owner) && dns.IsSubDomain(owner, fqdn) {
			return owner
		}
	}
	return ""
}

// checkReferral checks an RRSet the server answered with a referral: the NS
// RRSet at the cut against the authority section, address records of the
// child's nameservers against the glue; anything else is below the cut.
func checkReferral(ch RRSetCheck, msg *dns.Msg, fqdn, cut string, qtype uint16, rs zonefile.RRSet, zone string, opts VerifyOptions) RRSetCheck {
	var match []dns.RR
	switch {
	case qtype == dns.TypeNS && fqdn == cut:
		for _, rr := range msg.Ns {
			if rr.Header().Rrtype == dns.TypeNS && dns.CanonicalName(rr.Header().Name) == cut {
				match = append(match, rr)
			}
		}
	case qtype == dns.TypeA || qtype == dns.TypeAAAA:
		for _, rr := range msg.Extra {
			if rr.Header().Rrtype == qtype && dns.CanonicalName(rr.Header().Name) == fqdn {
				match = append(match, rr)
			}
		}
	}
	if len(match) == 0 {
		ch.Status = StatusBelowCut
		ch.Detail = fmt.Sprintf("below the zone cut at %s: the server refers to the child zone (not checked)", strings.TrimSuffix(cut, "."))
		return ch
	}
	ch = compareRRs(ch, match, rs, zone, opts)
	if ch.Status == StatusOK {
		what := "delegation of"
		if qtype != dns.TypeNS {
			what = "glue for the delegation of"
		}
		ch.Detail = fmt.Sprintf("%s %s (referral, AA=0 as expected)", what, strings.TrimSuffix(cut, "."))
	}
	return ch
}

func (c *Client) checkRRSet(ctx context.Context, addr, zone string, rs zonefile.RRSet, opts VerifyOptions) RRSetCheck {
	ch := RRSetCheck{Name: rs.Name, Type: rs.Type, WantTTL: rs.TTL, Want: rs.Values}
	qtype, ok := dns.StringToType[rs.Type]
	if !ok {
		ch.Status, ch.Detail = StatusError, "unknown type"
		return ch
	}
	fqdn := zonefile.AbsName(rs.Name, zone)
	msg, err := c.Query(ctx, addr, fqdn, qtype, false)
	if err != nil {
		ch.Status, ch.Detail = StatusError, err.Error()
		return ch
	}
	if !msg.Authoritative {
		if cut := referralCut(msg, fqdn, zone); cut != "" {
			return checkReferral(ch, msg, fqdn, cut, qtype, rs, zone, opts)
		}
		ch.Status = StatusNotAuthoritative
		ch.Detail = fmt.Sprintf("answer without AA bit (rcode %s)", dns.RcodeToString[msg.Rcode])
		return ch
	}
	switch msg.Rcode {
	case dns.RcodeSuccess:
	case dns.RcodeNameError:
		ch.Status, ch.Detail = StatusMissing, "NXDOMAIN"
		ch.Missing = rs.Values
		return ch
	default:
		ch.Status, ch.Detail = StatusError, "rcode "+dns.RcodeToString[msg.Rcode]
		return ch
	}
	match, cname := answersFor(msg, fqdn, qtype)
	if len(match) == 0 {
		ch.Status = StatusMissing
		ch.Missing = rs.Values
		ch.Detail = "no data"
		if cname != nil {
			ch.Detail = "CNAME " + cname.Target + " instead"
		}
		return ch
	}
	return compareRRs(ch, match, rs, zone, opts)
}

// compareRRs compares the RRs served for one RRSet with the desired values
// using the plan rules (order-insensitive, TXT by concatenated data, names
// as lower-case FQDNs) plus the TTL.
func compareRRs(ch RRSetCheck, match []dns.RR, rs zonefile.RRSet, zone string, opts VerifyOptions) RRSetCheck {
	wantKeys := map[string]string{}
	for _, v := range rs.Values {
		k, err := zonefile.CanonicalValue(rs.Type, v, zone)
		if err != nil {
			ch.Status, ch.Detail = StatusError, err.Error()
			return ch
		}
		wantKeys[k] = v
	}
	gotKeys := map[string]string{}
	minTTL := match[0].Header().Ttl
	for _, rr := range match {
		v := zonefile.APIValue(rr)
		ch.Got = append(ch.Got, v)
		gotKeys[zonefile.CanonicalRR(rr)] = v
		if rr.Header().Ttl < minTTL {
			minTTL = rr.Header().Ttl
		}
	}
	sort.Strings(ch.Got)
	ch.GotTTL = &minTTL
	for k, v := range wantKeys {
		if _, ok := gotKeys[k]; !ok {
			ch.Missing = append(ch.Missing, v)
		}
	}
	for k, v := range gotKeys {
		if _, ok := wantKeys[k]; !ok {
			ch.Extra = append(ch.Extra, v)
		}
	}
	sort.Strings(ch.Missing)
	sort.Strings(ch.Extra)
	var details []string
	if len(ch.Missing) > 0 || len(ch.Extra) > 0 {
		details = append(details, fmt.Sprintf("%d missing, %d extra", len(ch.Missing), len(ch.Extra)))
	}
	if !opts.IgnoreTTL && minTTL != rs.TTL {
		details = append(details, fmt.Sprintf("ttl %d, want %d", minTTL, rs.TTL))
	}
	if len(details) > 0 {
		ch.Status = StatusMismatch
		ch.Detail = strings.Join(details, "; ")
		return ch
	}
	ch.Status = StatusOK
	if rs.Type == "TXT" && !sameLayouts(rs.Values, ch.Got) {
		ch.Detail = "same TXT data, split into different character-strings"
	}
	return ch
}

func sameLayouts(a, b []string) bool {
	set := func(vals []string) map[string]bool {
		m := map[string]bool{}
		for _, v := range vals {
			l, err := zonefile.TXTLayout(v)
			if err != nil {
				l = v
			}
			m[l] = true
		}
		return m
	}
	sa, sb := set(a), set(b)
	if len(sa) != len(sb) {
		return false
	}
	for k := range sa {
		if !sb[k] {
			return false
		}
	}
	return true
}
