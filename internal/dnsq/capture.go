package dnsq

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/nicolasacchi/hdnsctl/internal/zonefile"
)

// DefaultCaptureNames is the built-in list of names queried by capture
// ("@" is the apex).
var DefaultCaptureNames = []string{
	"@", "www", "mail", "smtp", "imap", "pop", "ftp", "webmail", "autodiscover", "autoconfig",
	"_dmarc", "_domainkey",
	"default._domainkey", "google._domainkey", "k1._domainkey", "s1._domainkey", "s2._domainkey",
	"selector1._domainkey", "selector2._domainkey", "mail._domainkey", "dkim._domainkey",
	"_autodiscover._tcp", "_sip._tls", "_sipfederationtls._tcp", "_caldavs._tcp", "_carddavs._tcp",
	"_imaps._tcp", "_submission._tcp",
}

// DefaultCaptureTypes is the built-in list of types queried by capture.
var DefaultCaptureTypes = []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "SRV"}

// CaptureResult is a best-effort snapshot of a zone.
type CaptureResult struct {
	Zone             string           `json:"zone" yaml:"zone"`
	Server           string           `json:"server" yaml:"server"`
	Address          string           `json:"address" yaml:"address"`
	Time             string           `json:"time" yaml:"time"`
	Names            []string         `json:"names_queried" yaml:"names_queried"`
	Types            []string         `json:"types_queried" yaml:"types_queried"`
	Queries          int              `json:"queries" yaml:"queries"`
	RRSets           []zonefile.RRSet `json:"rrsets" yaml:"rrsets"`
	Wildcard         bool             `json:"wildcard_detected" yaml:"wildcard_detected"`
	NotAuthoritative int              `json:"non_authoritative_answers" yaml:"non_authoritative_answers"`
	Errors           []string         `json:"errors,omitempty" yaml:"errors,omitempty"`
	Zonefile         string           `json:"zonefile" yaml:"zonefile"`
}

// Capture queries names x types at server (RD=0) and records every answer
// owned by the queried name: RRs of the queried type, and CNAMEs as CNAMEs.
// Nothing is followed. Names are relative to zone ("@" = apex) or FQDNs.
func (c *Client) Capture(ctx context.Context, zone, server string, names, types []string) (*CaptureResult, error) {
	zone = zonefile.NormalizeZone(zone)
	if len(names) == 0 {
		names = DefaultCaptureNames
	}
	if len(types) == 0 {
		types = DefaultCaptureTypes
	}
	var rel []string
	seenName := map[string]bool{}
	for _, n := range names {
		r, err := zonefile.RelName(n, zone)
		if err != nil {
			return nil, err
		}
		if !seenName[r] {
			seenName[r] = true
			rel = append(rel, r)
		}
	}
	var qtypes []uint16
	var typeNames []string
	for _, t := range types {
		t = strings.ToUpper(strings.TrimSpace(t))
		qt, ok := dns.StringToType[t]
		if !ok {
			return nil, fmt.Errorf("unknown record type %q", t)
		}
		qtypes = append(qtypes, qt)
		typeNames = append(typeNames, t)
	}
	addr, err := c.ServerAddr(ctx, server)
	if err != nil {
		return nil, err
	}
	res := &CaptureResult{Zone: zone, Server: server, Address: addr, Names: rel, Types: typeNames,
		Time: time.Now().UTC().Format(time.RFC3339)}

	type job struct {
		name  string
		qtype uint16
	}
	var jobs []job
	for _, n := range rel {
		for _, qt := range qtypes {
			jobs = append(jobs, job{n, qt})
		}
	}
	res.Queries = len(jobs)
	answers := make([][]dns.RR, len(jobs))
	errs := make([]string, len(jobs))
	nonAA := make([]bool, len(jobs))
	parallel(len(jobs), c.concurrency(), func(i int) {
		j := jobs[i]
		fqdn := zonefile.AbsName(j.name, zone)
		msg, err := c.Query(ctx, addr, fqdn, j.qtype, false)
		if err != nil {
			errs[i] = err.Error()
			return
		}
		if msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
			errs[i] = fmt.Sprintf("%s %s: rcode %s", fqdn, dns.TypeToString[j.qtype], dns.RcodeToString[msg.Rcode])
			return
		}
		if !msg.Authoritative && msg.Rcode == dns.RcodeSuccess {
			nonAA[i] = true
		}
		match, cname := answersFor(msg, fqdn, j.qtype)
		if cname != nil {
			match = append(match, cname)
		}
		answers[i] = match
	})
	for i := range jobs {
		if errs[i] != "" {
			res.Errors = append(res.Errors, errs[i])
		}
		if nonAA[i] {
			res.NotAuthoritative++
		}
	}

	// Wildcard probe: a random label must not exist.
	probe := "_hdnsctl-probe-" + randomLabel() + "." + zone + "."
	for _, qt := range []uint16{dns.TypeA, dns.TypeTXT, dns.TypeCNAME} {
		if msg, err := c.Query(ctx, addr, probe, qt, false); err == nil && msg.Rcode == dns.RcodeSuccess && len(msg.Answer) > 0 {
			res.Wildcard = true
		}
	}

	var all []dns.RR
	for _, a := range answers {
		all = append(all, a...)
	}
	res.RRSets = groupRRs(all, zone)
	res.Zonefile = renderCapture(res)
	return res, nil
}

func randomLabel() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "x"
	}
	return hex.EncodeToString(b)
}

func groupRRs(rrs []dns.RR, zone string) []zonefile.RRSet {
	origin := zone + "."
	type grp struct {
		rs   zonefile.RRSet
		seen map[string]bool
	}
	groups := map[string]*grp{}
	for _, rr := range rrs {
		h := rr.Header()
		owner := dns.CanonicalName(h.Name)
		if !dns.IsSubDomain(origin, owner) {
			continue
		}
		name := "@"
		if owner != origin {
			name = strings.TrimSuffix(owner, "."+origin)
		}
		typ := dns.TypeToString[h.Rrtype]
		key := name + "/" + typ
		g := groups[key]
		if g == nil {
			g = &grp{rs: zonefile.RRSet{Name: name, Type: typ, TTL: h.Ttl}, seen: map[string]bool{}}
			groups[key] = g
		}
		if h.Ttl < g.rs.TTL {
			g.rs.TTL = h.Ttl
		}
		ck := zonefile.CanonicalRR(rr)
		if g.seen[ck] {
			continue
		}
		g.seen[ck] = true
		g.rs.Values = append(g.rs.Values, zonefile.APIValue(rr))
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := groups[keys[i]].rs, groups[keys[j]].rs
		if (a.Name == "@") != (b.Name == "@") {
			return a.Name == "@"
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Type < b.Type
	})
	out := make([]zonefile.RRSet, 0, len(keys))
	for _, k := range keys {
		rs := groups[k].rs
		sort.Strings(rs.Values)
		out = append(out, rs)
	}
	return out
}

func renderCapture(r *CaptureResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "; Best-effort capture of %s by hdnsctl capture\n", r.Zone)
	fmt.Fprintf(&b, "; Server: %s (%s), %s\n", r.Server, r.Address, r.Time)
	b.WriteString(";\n")
	b.WriteString("; WARNING: capture CANNOT enumerate a zone. Only the names and types listed\n")
	b.WriteString("; below were queried; any other record is missing from this file. Check it\n")
	b.WriteString("; against the DNS provider's control panel before using it.\n")
	b.WriteString(";\n")
	writeWrapped(&b, "; Names queried: ", r.Names)
	writeWrapped(&b, "; Types queried: ", r.Types)
	if r.Wildcard {
		b.WriteString("; NOTE: a wildcard record answers for non-existent names; some records below\n")
		b.WriteString(";       may be synthesized from it rather than exist as explicit records.\n")
	}
	if r.NotAuthoritative > 0 {
		fmt.Fprintf(&b, "; NOTE: %d answers lacked the AA bit: the server may not be authoritative.\n", r.NotAuthoritative)
	}
	if len(r.Errors) > 0 {
		fmt.Fprintf(&b, "; NOTE: %d queries failed; see the errors in the command output.\n", len(r.Errors))
	}
	b.WriteString("\n")
	b.WriteString(zonefile.Render(r.Zone, nil, r.RRSets))
	return b.String()
}

func writeWrapped(b *strings.Builder, prefix string, items []string) {
	line := prefix
	for i, it := range items {
		sep := ", "
		if i == len(items)-1 {
			sep = ""
		}
		if len(line)+len(it)+len(sep) > 78 && line != prefix {
			b.WriteString(strings.TrimRight(line, " ") + "\n")
			line = ";   "
		}
		line += it + sep
	}
	b.WriteString(line + "\n")
}
