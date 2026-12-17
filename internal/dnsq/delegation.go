package dnsq

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/miekg/dns"
)

// DelegatedNS is one nameserver the parent zone delegates to.
type DelegatedNS struct {
	Host          string   `json:"host" yaml:"host"`
	Addresses     []string `json:"addresses,omitempty" yaml:"addresses,omitempty"`
	Glue          bool     `json:"glue" yaml:"glue"`
	Hetzner       bool     `json:"hetzner" yaml:"hetzner"`
	Authoritative bool     `json:"authoritative" yaml:"authoritative"`
	SOASerial     uint32   `json:"soa_serial,omitempty" yaml:"soa_serial,omitempty"`
	Error         string   `json:"error,omitempty" yaml:"error,omitempty"`
}

// DS is one DS record the parent zone publishes for a domain.
type DS struct {
	KeyTag     uint16 `json:"key_tag" yaml:"key_tag"`
	Algorithm  uint8  `json:"algorithm" yaml:"algorithm"`
	DigestType uint8  `json:"digest_type" yaml:"digest_type"`
	Digest     string `json:"digest" yaml:"digest"`
}

// DS status of a delegation.
const (
	DSPresent = "present" // the parent publishes a DS: the delegation is DNSSEC-signed
	DSAbsent  = "absent"  // the parent publishes no DS
	DSUnknown = "unknown" // the DS query failed
)

// Delegation is what the parent zone says about a domain.
type Delegation struct {
	Domain           string        `json:"domain" yaml:"domain"`
	Parent           string        `json:"parent_zone" yaml:"parent_zone"`
	ParentServer     string        `json:"parent_server" yaml:"parent_server"`
	ParentAddress    string        `json:"parent_address" yaml:"parent_address"`
	Registered       bool          `json:"registered" yaml:"registered"`
	Nameservers      []DelegatedNS `json:"nameservers" yaml:"nameservers"`
	Hetzner          bool          `json:"delegated_to_hetzner" yaml:"delegated_to_hetzner"`
	AllAuthoritative bool          `json:"all_authoritative" yaml:"all_authoritative"`
	// DSStatus is DSPresent, DSAbsent or DSUnknown (empty when the domain
	// is not registered). Hetzner DNS does not sign zones: a DS at the
	// parent with Hetzner nameservers makes validating resolvers SERVFAIL.
	DSStatus         string `json:"ds_status,omitempty" yaml:"ds_status,omitempty"`
	DS               []DS   `json:"ds" yaml:"ds"`
	DSTTL            uint32 `json:"ds_ttl,omitempty" yaml:"ds_ttl,omitempty"`
	DSError          string `json:"ds_error,omitempty" yaml:"ds_error,omitempty"`
	SignedDelegation bool   `json:"dnssec_signed_delegation" yaml:"dnssec_signed_delegation"`
}

// NSHosts returns the delegated NS host names.
func (d *Delegation) NSHosts() []string {
	var out []string
	for _, n := range d.Nameservers {
		out = append(out, n.Host)
	}
	return out
}

func parentOf(name string) string {
	labels := dns.SplitDomainName(name)
	if len(labels) <= 1 {
		return "."
	}
	return dns.Fqdn(strings.Join(labels[1:], "."))
}

// FindParent finds the closest enclosing zone of domain that has NS records,
// asking the recursive resolver, and returns its name and NS hosts.
func (c *Client) FindParent(ctx context.Context, domain string) (string, []string, error) {
	res, err := c.ResolverAddr()
	if err != nil {
		return "", nil, err
	}
	for p := parentOf(domain); p != "." && p != ""; p = parentOf(p) {
		msg, err := c.Query(ctx, res, p, dns.TypeNS, true)
		if err != nil {
			return "", nil, err
		}
		var hosts []string
		for _, rr := range msg.Answer {
			if ns, ok := rr.(*dns.NS); ok && dns.CanonicalName(ns.Hdr.Name) == p {
				hosts = append(hosts, dns.CanonicalName(ns.Ns))
			}
		}
		if len(hosts) > 0 {
			return p, sortedHosts(hosts), nil
		}
	}
	return "", nil, fmt.Errorf("%s: %w", domain, errNoParent)
}

// Delegation asks a server of the parent zone (non-recursively) which NS the
// registry delegates domain to, then checks that each of them answers
// authoritatively (AA bit) with a SOA for the domain.
func (c *Client) Delegation(ctx context.Context, domain string) (*Delegation, error) {
	domain = dns.CanonicalName(domain)
	d := &Delegation{Domain: strings.TrimSuffix(domain, "."), DS: []DS{}}
	parent, parentNS, err := c.FindParent(ctx, domain)
	if err != nil {
		return nil, err
	}
	d.Parent = parent

	var resp *dns.Msg
	var lastErr error
	for _, host := range parentNS {
		addrs, err := c.LookupHost(ctx, host, "53")
		if err != nil {
			lastErr = err
			continue
		}
		for _, a := range addrs {
			msg, err := c.Query(ctx, a, domain, dns.TypeNS, false)
			if err != nil {
				lastErr = err
				continue
			}
			if msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
				lastErr = fmt.Errorf("%s answered %s", host, dns.RcodeToString[msg.Rcode])
				continue
			}
			resp, d.ParentServer, d.ParentAddress = msg, strings.TrimSuffix(host, "."), a
			break
		}
		if resp != nil {
			break
		}
	}
	if resp == nil {
		return nil, fmt.Errorf("no server of %s answered: %w", parent, lastErr)
	}
	if resp.Rcode == dns.RcodeNameError {
		return d, nil // not registered
	}

	glue := map[string][]string{}
	for _, rr := range resp.Extra {
		switch a := rr.(type) {
		case *dns.A:
			n := dns.CanonicalName(a.Hdr.Name)
			glue[n] = append(glue[n], net.JoinHostPort(a.A.String(), "53"))
		case *dns.AAAA:
			n := dns.CanonicalName(a.Hdr.Name)
			glue[n] = append(glue[n], net.JoinHostPort(a.AAAA.String(), "53"))
		}
	}
	var hosts []string
	for _, rr := range append(append([]dns.RR{}, resp.Ns...), resp.Answer...) {
		if ns, ok := rr.(*dns.NS); ok && dns.CanonicalName(ns.Hdr.Name) == domain {
			hosts = append(hosts, dns.CanonicalName(ns.Ns))
		}
	}
	hosts = uniq(sortedHosts(hosts))
	d.Registered = len(hosts) > 0

	if d.Registered {
		c.parentDS(ctx, d, domain)
	}

	d.Nameservers = make([]DelegatedNS, len(hosts))
	parallel(len(hosts), c.concurrency(), func(i int) {
		d.Nameservers[i] = c.checkNS(ctx, domain, hosts[i], glue[hosts[i]])
	})
	d.Hetzner = len(hosts) > 0
	d.AllAuthoritative = len(hosts) > 0
	for _, n := range d.Nameservers {
		if !n.Hetzner {
			d.Hetzner = false
		}
		if !n.Authoritative {
			d.AllAuthoritative = false
		}
	}
	return d, nil
}

// parentDS asks the parent server that answered the NS query (RD=0) for the
// DS RRset of domain. A failure never fails the delegation check: it is
// reported as DSUnknown with the error.
func (c *Client) parentDS(ctx context.Context, d *Delegation, domain string) {
	msg, err := c.Query(ctx, d.ParentAddress, domain, dns.TypeDS, false)
	if err != nil {
		d.DSStatus, d.DSError = DSUnknown, err.Error()
		return
	}
	if msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
		d.DSStatus, d.DSError = DSUnknown, fmt.Sprintf("%s answered %s to the DS query", d.ParentServer, dns.RcodeToString[msg.Rcode])
		return
	}
	for _, rr := range msg.Answer {
		if ds, ok := rr.(*dns.DS); ok && dns.CanonicalName(ds.Hdr.Name) == domain {
			d.DS = append(d.DS, DS{KeyTag: ds.KeyTag, Algorithm: ds.Algorithm, DigestType: ds.DigestType, Digest: strings.ToLower(ds.Digest)})
			if d.DSTTL == 0 || ds.Hdr.Ttl < d.DSTTL {
				d.DSTTL = ds.Hdr.Ttl
			}
		}
	}
	switch {
	case len(d.DS) > 0:
		d.DSStatus, d.SignedDelegation = DSPresent, true
	case msg.Authoritative:
		d.DSStatus = DSAbsent
	default:
		// No DS and no AA bit: the server did not answer for the parent
		// side (e.g. a referral), so absence is not proven.
		d.DSStatus, d.DSError = DSUnknown, fmt.Sprintf("%s answered the DS query without the AA bit and without DS records", d.ParentServer)
	}
}

func (c *Client) checkNS(ctx context.Context, domain, host string, glue []string) DelegatedNS {
	n := DelegatedNS{Host: host, Hetzner: IsHetznerNS(host), Glue: len(glue) > 0}
	addrs := glue
	if len(addrs) == 0 {
		var err error
		addrs, err = c.LookupHost(ctx, host, "53")
		if err != nil {
			n.Error = err.Error()
			return n
		}
	}
	n.Addresses = addrs
	var lastErr error
	for _, a := range addrs {
		msg, err := c.Query(ctx, a, domain, dns.TypeSOA, false)
		if err != nil {
			lastErr = err
			continue
		}
		for _, rr := range msg.Answer {
			if soa, ok := rr.(*dns.SOA); ok && dns.CanonicalName(soa.Hdr.Name) == domain {
				n.SOASerial = soa.Serial
				n.Authoritative = msg.Authoritative
			}
		}
		if !n.Authoritative {
			n.Error = fmt.Sprintf("no authoritative SOA (rcode %s, AA=%v)", dns.RcodeToString[msg.Rcode], msg.Authoritative)
		}
		return n
	}
	if lastErr != nil {
		n.Error = lastErr.Error()
	}
	return n
}

func uniq(s []string) []string {
	var out []string
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}
