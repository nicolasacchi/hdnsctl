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
		if ch.Status == StatusOK {
			rep.OK++
		} else {
			rep.Failed++
		}
	}
	return rep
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
	return ch
}
