// Package dnstest runs hermetic in-process DNS servers for tests.
package dnstest

import (
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

// Zone is a minimal authoritative server for one zone loaded from a zone
// file. It answers with AA set, returns CNAMEs for other types, expands
// "*" wildcards one level deep and answers NXDOMAIN for unknown names.
type Zone struct {
	Origin      string
	RRs         map[string][]dns.RR
	Names       map[string]bool
	AA          bool
	TruncateUDP bool
	TCPQueries  atomic.Int32
	RDQueries   atomic.Int32
}

func key(name string, t uint16) string { return dns.CanonicalName(name) + "|" + dns.TypeToString[t] }

// LoadZone parses content (BIND format) for origin.
func LoadZone(t testing.TB, origin, content string) *Zone {
	t.Helper()
	z := &Zone{Origin: dns.CanonicalName(origin), RRs: map[string][]dns.RR{}, Names: map[string]bool{}, AA: true}
	zp := dns.NewZoneParser(strings.NewReader(content), z.Origin, "")
	zp.SetDefaultTTL(3600)
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		k := key(rr.Header().Name, rr.Header().Rrtype)
		z.RRs[k] = append(z.RRs[k], rr)
		z.Names[dns.CanonicalName(rr.Header().Name)] = true
	}
	if err := zp.Err(); err != nil {
		t.Fatal(err)
	}
	return z
}

func parentOf(name string) string {
	labels := dns.SplitDomainName(name)
	if len(labels) <= 1 {
		return "."
	}
	return dns.Fqdn(strings.Join(labels[1:], "."))
}

// ServeDNS implements dns.Handler.
func (z *Zone) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	if r.RecursionDesired {
		z.RDQueries.Add(1)
	}
	if w.RemoteAddr().Network() == "tcp" {
		z.TCPQueries.Add(1)
	}
	q := r.Question[0]
	qn := dns.CanonicalName(q.Name)
	if !dns.IsSubDomain(z.Origin, qn) {
		m.Rcode = dns.RcodeRefused
		w.WriteMsg(m)
		return
	}
	m.Authoritative = z.AA
	if ans, ok := z.RRs[key(qn, q.Qtype)]; ok {
		m.Answer = ans
	} else if c, ok := z.RRs[key(qn, dns.TypeCNAME)]; ok {
		m.Answer = c
	} else if wc, ok := z.RRs[key("*."+parentOf(qn), q.Qtype)]; ok && !z.Names[qn] {
		for _, x := range wc {
			c := dns.Copy(x)
			c.Header().Name = qn
			m.Answer = append(m.Answer, c)
		}
	} else if !z.Names[qn] {
		m.Rcode = dns.RcodeNameError
	}
	if z.TruncateUDP && w.RemoteAddr().Network() == "udp" {
		m.Truncated = true
		m.Answer = nil
	}
	w.WriteMsg(m)
}

// Serve starts UDP and TCP listeners for h on the same 127.0.0.1 port and
// returns "127.0.0.1:port". Servers stop at test cleanup.
func Serve(t testing.TB, h dns.Handler) string {
	t.Helper()
	for i := 0; i < 20; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := pc.LocalAddr().String()
		l, err := net.Listen("tcp", addr)
		if err != nil {
			pc.Close()
			continue
		}
		udp := &dns.Server{PacketConn: pc, Handler: h}
		tcp := &dns.Server{Listener: l, Handler: h}
		go udp.ActivateAndServe()
		go tcp.ActivateAndServe()
		t.Cleanup(func() {
			udp.Shutdown()
			tcp.Shutdown()
		})
		return addr
	}
	t.Fatal("could not bind UDP and TCP on the same port")
	return ""
}
