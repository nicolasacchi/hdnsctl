// Package dnsq sends DNS queries straight to authoritative servers: verify a
// zone against its intended data, inspect the delegation at the parent and
// capture a best-effort snapshot of a zone without AXFR.
package dnsq

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Client sends DNS queries.
type Client struct {
	// Timeout per query attempt (default 4s).
	Timeout time.Duration
	// Resolver is the recursive resolver ("ip:port") used to find the
	// parent zone and to resolve nameserver host names. Empty: the first
	// nameserver in /etc/resolv.conf, falling back to the system resolver
	// for host lookups.
	Resolver string
	// HostAddrs resolves a nameserver host name to "ip:port" addresses.
	// Default: A/AAAA lookups (IPv4 first) on port 53. Tests override it.
	HostAddrs func(ctx context.Context, host string) ([]string, error)
	// Concurrency bounds parallel queries (default 8).
	Concurrency int
}

func (c *Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 4 * time.Second
}

func (c *Client) concurrency() int {
	if c.Concurrency > 0 {
		return c.Concurrency
	}
	return 8
}

// Exchange sends m over UDP and retries over TCP when the answer is
// truncated.
func (c *Client) Exchange(ctx context.Context, m *dns.Msg, addr string) (*dns.Msg, error) {
	udp := &dns.Client{Net: "udp", Timeout: c.timeout(), UDPSize: 1232}
	r, _, err := udp.ExchangeContext(ctx, m, addr)
	if err == nil && r != nil && r.Truncated {
		tcp := &dns.Client{Net: "tcp", Timeout: c.timeout()}
		r, _, err = tcp.ExchangeContext(ctx, m, addr)
	}
	if err != nil {
		return nil, fmt.Errorf("query %s %s at %s: %w", m.Question[0].Name, dns.TypeToString[m.Question[0].Qtype], addr, err)
	}
	return r, nil
}

// Query asks addr for name/qtype. recursive sets the RD bit; queries to
// authoritative servers use recursive=false (RD=0).
func (c *Client) Query(ctx context.Context, addr, name string, qtype uint16, recursive bool) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = recursive
	m.SetEdns0(1232, false)
	return c.Exchange(ctx, m, addr)
}

// ResolverAddr returns the recursive resolver address.
func (c *Client) ResolverAddr() (string, error) {
	if c.Resolver != "" {
		return withPort(c.Resolver), nil
	}
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cfg.Servers) == 0 {
		return "", fmt.Errorf("no recursive resolver found in /etc/resolv.conf; pass --resolver")
	}
	return net.JoinHostPort(cfg.Servers[0], cfg.Port), nil
}

func withPort(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(strings.Trim(s, "[]"), "53")
}

// LookupHost resolves a host name to "ip:port" addresses (IPv4 first).
func (c *Client) LookupHost(ctx context.Context, host, port string) ([]string, error) {
	if c.HostAddrs != nil {
		return c.HostAddrs(ctx, host)
	}
	if port == "" {
		port = "53"
	}
	var v4, v6 []string
	if c.Resolver != "" {
		r := withPort(c.Resolver)
		for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
			msg, err := c.Query(ctx, r, host, qt, true)
			if err != nil {
				continue
			}
			for _, rr := range msg.Answer {
				switch a := rr.(type) {
				case *dns.A:
					v4 = append(v4, net.JoinHostPort(a.A.String(), port))
				case *dns.AAAA:
					v6 = append(v6, net.JoinHostPort(a.AAAA.String(), port))
				}
			}
		}
	} else {
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, strings.TrimSuffix(host, "."))
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", host, err)
		}
		for _, ip := range ips {
			if ip.IP.To4() != nil {
				v4 = append(v4, net.JoinHostPort(ip.IP.String(), port))
			} else {
				v6 = append(v6, net.JoinHostPort(ip.IP.String(), port))
			}
		}
	}
	out := append(v4, v6...)
	if len(out) == 0 {
		return nil, fmt.Errorf("resolve %s: no addresses", host)
	}
	return out, nil
}

// ServerAddr turns "host[:port]" or "ip[:port]" into one "ip:port".
func (c *Client) ServerAddr(ctx context.Context, server string) (string, error) {
	host, port := server, "53"
	if h, p, err := net.SplitHostPort(server); err == nil {
		host, port = h, p
		if _, err := strconv.Atoi(p); err != nil {
			return "", fmt.Errorf("invalid port in %q", server)
		}
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return net.JoinHostPort(ip.String(), port), nil
	}
	addrs, err := c.LookupHost(ctx, host, port)
	if err != nil {
		return "", err
	}
	return addrs[0], nil
}

// parallel runs fn(i) for i in [0,n) with bounded concurrency.
func parallel(n, limit int, fn func(i int)) {
	if limit < 1 {
		limit = 1
	}
	sem := make(chan struct{}, limit)
	done := make(chan struct{}, n)
	for i := 0; i < n; i++ {
		sem <- struct{}{}
		go func(i int) {
			defer func() { <-sem; done <- struct{}{} }()
			fn(i)
		}(i)
	}
	for i := 0; i < n; i++ {
		<-done
	}
}

// answersFor returns the answer RRs owned by name with type qtype, plus a
// CNAME at name if present.
func answersFor(msg *dns.Msg, name string, qtype uint16) (match []dns.RR, cname *dns.CNAME) {
	name = dns.CanonicalName(name)
	for _, rr := range msg.Answer {
		h := rr.Header()
		if dns.CanonicalName(h.Name) != name {
			continue
		}
		if h.Rrtype == qtype {
			match = append(match, rr)
		} else if c, ok := rr.(*dns.CNAME); ok {
			cname = c
		}
	}
	return match, cname
}

// IsHetznerNS reports whether host is a Hetzner DNS nameserver
// (e.g. hydrogen.ns.hetzner.com., oxygen.ns.hetzner.com., helium.ns.hetzner.de.).
func IsHetznerNS(host string) bool {
	h := dns.CanonicalName(host)
	return strings.HasSuffix(h, ".ns.hetzner.com.") || strings.HasSuffix(h, ".ns.hetzner.de.")
}

func sortedHosts(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

var errNoParent = errors.New("could not find the parent zone")
