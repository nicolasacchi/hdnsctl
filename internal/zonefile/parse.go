package zonefile

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"github.com/nicolasacchi/hdnsctl/internal/hcloud"
)

// DefaultTTL is used for records that have no explicit TTL when the file has
// no $TTL directive and no earlier record with a TTL. It equals the spec's
// default zone TTL ("default": 3600).
const DefaultTTL uint32 = 3600

// TTL bounds of the API for RRSets and zones: "Must be in between 60s and
// 2147483647s" (minimum/maximum of every ttl field in the spec).
const (
	MinTTL uint32 = 60
	MaxTTL uint32 = 2147483647
)

// CheckTTL returns an error when ttl is outside the API range.
func CheckTTL(what string, ttl int64) error {
	if ttl < int64(MinTTL) || ttl > int64(MaxTTL) {
		return fmt.Errorf("%s %d is outside the range the Hetzner API accepts (%d..%d)", what, ttl, MinTTL, MaxTTL)
	}
	return nil
}

// RRSet is a desired RRSet: API name ("@" = apex), type, the effective TTL
// resolved by BIND rules, and values in API format.
type RRSet struct {
	Name   string   `json:"name" yaml:"name"`
	Type   string   `json:"type" yaml:"type"`
	TTL    uint32   `json:"ttl" yaml:"ttl"`
	Values []string `json:"values" yaml:"values"`
}

// Key returns "name/TYPE", the RRSet ID format of the API ("The ID is
// composed of the name and type, joined with a slash (e.g. `www/AAAA`)").
func (r RRSet) Key() string { return r.Name + "/" + r.Type }

// Dropped is an RRSet left out of the desired state, with the reason.
type Dropped struct {
	Name   string   `json:"name" yaml:"name"`
	Type   string   `json:"type" yaml:"type"`
	TTL    uint32   `json:"ttl" yaml:"ttl"`
	Values []string `json:"values" yaml:"values"`
	Reason string   `json:"reason" yaml:"reason"`
}

// Parsed is the result of parsing a zone file.
type Parsed struct {
	Zone         string    `json:"zone" yaml:"zone"`
	DirectiveTTL *uint32   `json:"directive_ttl,omitempty" yaml:"directive_ttl,omitempty"`
	RRSets       []RRSet   `json:"rrsets" yaml:"rrsets"`
	Dropped      []Dropped `json:"dropped,omitempty" yaml:"dropped,omitempty"`
	Unsupported  []Dropped `json:"unsupported,omitempty" yaml:"unsupported,omitempty"`
	Warnings     []string  `json:"warnings,omitempty" yaml:"warnings,omitempty"`
}

// Options controls parsing and sanitising.
type Options struct {
	// DefaultTTL applies to records without TTL when neither $TTL nor an
	// earlier record set one. 0 means DefaultTTL (3600).
	DefaultTTL uint32
	// KeepSOA keeps the SOA record (dropped by default: Hetzner manages it).
	KeepSOA bool
	// KeepApexNS keeps NS records at the apex (dropped by default: they
	// would point the zone at the previous provider).
	KeepApexNS bool
}

// Drop reasons.
const (
	ReasonSOA         = "SOA is managed by Hetzner"
	ReasonApexNS      = "apex NS are the Hetzner-assigned nameservers"
	ReasonUnsupported = "record type not supported by the Hetzner API"
)

// Parse parses a BIND zone file for zone. $ORIGIN defaults to the zone.
func Parse(r io.Reader, zone string, opts Options) (*Parsed, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read zone file: %w", err)
	}
	return ParseString(string(b), zone, opts)
}

var ttlDirective = regexp.MustCompile(`(?mi)^\$TTL[ \t]+([0-9a-z]+)`)

// ParseString is Parse for an in-memory zone file.
//
// TTL rules (explicit, tested): a record's TTL is its own TTL; otherwise the
// $TTL directive in effect; otherwise the TTL of the previous record (RFC
// 1035 behaviour, as implemented by miekg/dns); otherwise opts.DefaultTTL.
// If the RRs of one RRSet carry different TTLs the lowest wins and a warning
// is emitted (an RRSet has a single TTL, RFC 2181 5.2).
func ParseString(content, zone string, opts Options) (*Parsed, error) {
	zone = NormalizeZone(zone)
	if zone == "" {
		return nil, fmt.Errorf("zone name is required")
	}
	origin := zone + "."
	def := opts.DefaultTTL
	if def == 0 {
		def = DefaultTTL
	}
	p := &Parsed{Zone: zone}
	if m := ttlDirective.FindStringSubmatch(content); m != nil {
		if v, ok := ParseTTL(m[1]); ok {
			p.DirectiveTTL = &v
		}
	}

	zp := dns.NewZoneParser(strings.NewReader(content), origin, "")
	zp.SetDefaultTTL(def)
	// $INCLUDE stays disabled (miekg default): a zone file must not read
	// other local files.

	type group struct {
		rrset  RRSet
		keys   map[string]bool
		ttlSet map[uint32]bool
	}
	groups := map[string]*group{}
	var order []string

	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		h := rr.Header()
		if h.Class != dns.ClassINET {
			return nil, fmt.Errorf("%s: only class IN is supported", h.Name)
		}
		owner := strings.ToLower(h.Name)
		if !dns.IsSubDomain(origin, owner) {
			return nil, fmt.Errorf("record %s %s is outside zone %s", h.Name, dns.TypeToString[h.Rrtype], zone)
		}
		name := relFromFQDN(owner, origin)
		typ := dns.TypeToString[h.Rrtype]
		if typ == "" {
			typ = fmt.Sprintf("TYPE%d", h.Rrtype)
		}
		key := name + "/" + typ
		g := groups[key]
		if g == nil {
			g = &group{rrset: RRSet{Name: name, Type: typ, TTL: h.Ttl}, keys: map[string]bool{}, ttlSet: map[uint32]bool{}}
			groups[key] = g
			order = append(order, key)
		}
		g.ttlSet[h.Ttl] = true
		if h.Ttl < g.rrset.TTL {
			g.rrset.TTL = h.Ttl
		}
		ck := CanonicalRR(rr)
		if g.keys[ck] {
			continue
		}
		g.keys[ck] = true
		g.rrset.Values = append(g.rrset.Values, APIValue(rr))
		if t, ok := rr.(*dns.TXT); ok {
			if w := spfGlueWarning(key, txtParts(t.Txt)); w != "" {
				p.Warnings = append(p.Warnings, w)
			}
		}
	}
	if err := zp.Err(); err != nil {
		return nil, fmt.Errorf("parse zone file: %w", err)
	}

	cnames := map[string]bool{}
	others := map[string]bool{}
	for _, key := range order {
		g := groups[key]
		rs := g.rrset
		if endsWithZone(rs.Name, zone) {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s: owner %s.%s. repeats the zone name (missing trailing dot?)", key, rs.Name, zone))
		}
		if len(g.ttlSet) > 1 {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s has records with different TTLs; using the lowest (%d)", key, rs.TTL))
		}
		switch {
		case rs.Type == "SOA" && !opts.KeepSOA:
			p.Dropped = append(p.Dropped, dropped(rs, ReasonSOA))
			continue
		case rs.Type == "NS" && rs.Name == "@" && !opts.KeepApexNS:
			p.Dropped = append(p.Dropped, dropped(rs, ReasonApexNS))
			continue
		case !hcloud.IsSupportedType(rs.Type):
			reason := ReasonUnsupported
			if rs.Type == "SPF" {
				reason += " (publish SPF policies as TXT)"
			}
			p.Unsupported = append(p.Unsupported, dropped(rs, reason))
			continue
		}
		if rs.Type == "CNAME" {
			cnames[rs.Name] = true
			if len(rs.Values) > 1 {
				p.Warnings = append(p.Warnings, fmt.Sprintf("%s has %d CNAME records; only one is allowed", key, len(rs.Values)))
			}
		} else {
			others[rs.Name] = true
		}
		p.RRSets = append(p.RRSets, rs)
	}
	for n := range cnames {
		if others[n] {
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s has a CNAME next to other record types", n))
		}
	}
	sort.Strings(p.Warnings)
	return p, nil
}

// endsWithZone reports whether an API name equals or ends with the zone
// name, which the API rejects ("must not end with a dot or the Zone name").
// In a zone file it almost always means a missing trailing dot
// ("example.com" instead of "example.com." or "@").
func endsWithZone(name, zone string) bool {
	return name == zone || strings.HasSuffix(name, "."+zone)
}

// spfGlueWarning flags an SPF policy that fits in one string but is split
// into several without a space at a boundary: SPF readers join the strings
// without adding spaces (RFC 7208 3.3), so unquoted "v=spf1 -all" in a zone
// file becomes "v=spf1-all".
func spfGlueWarning(key string, parts [][]byte) string {
	if len(parts) < 2 {
		return ""
	}
	var all []byte
	for _, p := range parts {
		all = append(all, p...)
	}
	if len(all) > MaxTXTChunk || !strings.HasPrefix(strings.ToLower(string(all)), "v=spf1") {
		return ""
	}
	for i := 0; i+1 < len(parts); i++ {
		a, b := parts[i], parts[i+1]
		if len(a) > 0 && len(b) > 0 && a[len(a)-1] != ' ' && b[0] != ' ' {
			return fmt.Sprintf("%s: SPF policy is split into %d strings without a space at a boundary; SPF readers join them as %q (quote the whole policy as one string)", key, len(parts), string(all))
		}
	}
	return ""
}

// CheckAPI returns an error listing the RRSets the Hetzner API would reject:
// a TTL outside 60..2147483647, or a name that ends with the zone name.
// plan, apply, zones create and zones import call it before any request so
// that a run never stops half-way on a predictable 422.
func (p *Parsed) CheckAPI() error {
	var probs []string
	for _, rs := range p.RRSets {
		if err := CheckTTL("TTL", int64(rs.TTL)); err != nil {
			probs = append(probs, fmt.Sprintf("%s: %v", rs.Key(), err))
		}
		if endsWithZone(rs.Name, p.Zone) {
			probs = append(probs, fmt.Sprintf("%s: the name ends with the zone name (owner %s.%s.); write the apex as @ or end absolute names with a dot", rs.Key(), rs.Name, p.Zone))
		}
	}
	if len(probs) > 0 {
		return fmt.Errorf("the zone file has %d RRSet(s) the Hetzner API would reject:\n  %s", len(probs), strings.Join(probs, "\n  "))
	}
	return nil
}

func dropped(rs RRSet, reason string) Dropped {
	return Dropped{Name: rs.Name, Type: rs.Type, TTL: rs.TTL, Values: rs.Values, Reason: reason}
}

// ParseTTL parses a TTL in seconds or BIND unit form (1h30m, 1d, 2w).
func ParseTTL(s string) (uint32, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, false
	}
	if n, err := strconv.ParseUint(s, 10, 32); err == nil {
		return uint32(n), true
	}
	var total, cur uint64
	digits := false
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			cur = cur*10 + uint64(c-'0')
			digits = true
		default:
			if !digits {
				return 0, false
			}
			mult := map[rune]uint64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[c]
			if mult == 0 {
				return 0, false
			}
			total += cur * mult
			cur, digits = 0, false
		}
	}
	if digits {
		total += cur
	}
	if total > 1<<31-1 {
		return 0, false
	}
	return uint32(total), true
}

// Render writes RRSets as a BIND zone file with $ORIGIN set to the zone and
// an optional $TTL. Names are relative ("@" for the apex), values in API
// format, every record with an explicit TTL.
func Render(zone string, ttl *uint32, rrsets []RRSet) string {
	zone = NormalizeZone(zone)
	var b strings.Builder
	fmt.Fprintf(&b, "$ORIGIN %s.\n", zone)
	if ttl != nil {
		fmt.Fprintf(&b, "$TTL %d\n", *ttl)
	}
	b.WriteString("\n")
	for _, rs := range rrsets {
		for _, v := range rs.Values {
			fmt.Fprintf(&b, "%s\t%d\tIN\t%s\t%s\n", rs.Name, rs.TTL, rs.Type, v)
		}
	}
	return b.String()
}
