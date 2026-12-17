package dnsq

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/nicolasacchi/hdnsctl/internal/dnstest"
	"github.com/nicolasacchi/hdnsctl/internal/zonefile"
)

func loadFake(t *testing.T, origin, content string) *dnstest.Zone {
	return dnstest.LoadZone(t, origin, content)
}

func serve(t *testing.T, h dns.Handler) string { return dnstest.Serve(t, h) }

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func testClient() *Client { return &Client{Timeout: 2 * time.Second} }

func TestVerifyAllOK(t *testing.T) {
	src := fixture(t, "google-example-com.zone")
	f := loadFake(t, "example.com", src)
	addr := serve(t, f)
	desired, err := zonefile.ParseString(src, "example.com", zonefile.Options{})
	if err != nil {
		t.Fatal(err)
	}
	rep := testClient().Verify(context.Background(), addr, "example.com", desired.RRSets, VerifyOptions{})
	if rep.Failed != 0 || rep.OK != len(desired.RRSets) {
		for _, c := range rep.Checks {
			if c.Status != StatusOK {
				t.Logf("%s/%s %s %s", c.Name, c.Type, c.Status, c.Detail)
			}
		}
		t.Fatalf("ok=%d failed=%d", rep.OK, rep.Failed)
	}
	if f.RDQueries.Load() != 0 {
		t.Fatal("verify must send RD=0")
	}
	// The variant (different quoting/case/splitting) verifies too.
	variant, _ := zonefile.ParseString(fixture(t, "example-com-variant.zone"), "example.com", zonefile.Options{})
	rep = testClient().Verify(context.Background(), addr, "example.com", variant.RRSets, VerifyOptions{})
	if rep.Failed != 0 {
		t.Fatalf("variant failed: %+v", rep.Checks)
	}
}

func TestVerifyMismatches(t *testing.T) {
	served := `$ORIGIN example.com.
@    300 IN SOA ns1.example.net. hostmaster.example.net. 1 7200 3600 1209600 300
@    300 IN A 192.0.2.10
@    300 IN MX 10 mx1.example.net.
@    300 IN MX 30 mx3.example.net.
www  600 IN CNAME example.com.
txt  300 IN TXT "v=spf1 -all"
`
	desired := `$ORIGIN example.com.
@    300 IN A 192.0.2.10
@    300 IN MX 10 mx1.example.net.
@    300 IN MX 20 mx2.example.net.
www  300 IN CNAME example.com.
txt  300 IN TXT "v=spf1 " "-all"
gone 300 IN A 192.0.2.99
txt  300 IN A 192.0.2.98
`
	addr := serve(t, loadFake(t, "example.com", served))
	d, err := zonefile.ParseString(desired, "example.com", zonefile.Options{})
	if err != nil {
		t.Fatal(err)
	}
	rep := testClient().Verify(context.Background(), addr, "example.com", d.RRSets, VerifyOptions{})
	got := map[string]RRSetCheck{}
	for _, c := range rep.Checks {
		got[c.Name+"/"+c.Type] = c
	}
	want := map[string]string{
		"@/A": StatusOK, "@/MX": StatusMismatch, "www/CNAME": StatusMismatch,
		"txt/TXT": StatusOK, "gone/A": StatusMissing, "txt/A": StatusMissing,
	}
	for k, st := range want {
		if got[k].Status != st {
			t.Errorf("%s = %s (%s), want %s", k, got[k].Status, got[k].Detail, st)
		}
	}
	if mx := got["@/MX"]; strings.Join(mx.Missing, ",") != "20 mx2.example.net." || strings.Join(mx.Extra, ",") != "30 mx3.example.net." {
		t.Errorf("MX diff = %+v", mx)
	}
	if !strings.Contains(got["www/CNAME"].Detail, "ttl 600, want 300") {
		t.Errorf("www detail = %q", got["www/CNAME"].Detail)
	}
	if rep.Failed != 4 {
		t.Errorf("failed = %d", rep.Failed)
	}
	rep = testClient().Verify(context.Background(), addr, "example.com", d.RRSets, VerifyOptions{IgnoreTTL: true})
	for _, c := range rep.Checks {
		if c.Name == "www" && c.Status != StatusOK {
			t.Errorf("--ignore-ttl: www = %s", c.Status)
		}
	}
}

func TestVerifyNotAuthoritative(t *testing.T) {
	f := loadFake(t, "example.com", "@ 300 IN A 192.0.2.1\n")
	f.AA = false
	addr := serve(t, f)
	d, _ := zonefile.ParseString("@ 300 IN A 192.0.2.1\n", "example.com", zonefile.Options{})
	rep := testClient().Verify(context.Background(), addr, "example.com", d.RRSets, VerifyOptions{})
	if rep.Checks[0].Status != StatusNotAuthoritative {
		t.Fatalf("status = %s", rep.Checks[0].Status)
	}
}

func TestTCPFallbackOnTruncation(t *testing.T) {
	f := loadFake(t, "example.com", "@ 300 IN A 192.0.2.1\n")
	f.TruncateUDP = true
	addr := serve(t, f)
	msg, err := testClient().Query(context.Background(), addr, "example.com.", dns.TypeA, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Answer) != 1 || f.TCPQueries.Load() != 1 {
		t.Fatalf("answers=%d tcp=%d", len(msg.Answer), f.TCPQueries.Load())
	}
}

func TestVerifyUnreachableServer(t *testing.T) {
	c := &Client{Timeout: 200 * time.Millisecond}
	d, _ := zonefile.ParseString("@ 300 IN A 192.0.2.1\n", "example.com", zonefile.Options{})
	// Port 9 (discard) on loopback: nothing answers DNS there.
	rep := c.Verify(context.Background(), "127.0.0.1:9", "example.com", d.RRSets, VerifyOptions{})
	if rep.Failed != 1 || rep.Checks[0].Status != StatusError {
		t.Fatalf("report = %+v", rep)
	}
}

// delegationServer plays three roles on one address: recursive resolver
// for "com." NS, the com. parent (referrals, AA=0) and the child zones.
type delegationServer struct{}

func (delegationServer) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	q := r.Question[0]
	name := dns.CanonicalName(q.Name)
	rr := func(s string) dns.RR { x, _ := dns.NewRR(s); return x }
	switch {
	case name == "com." && q.Qtype == dns.TypeNS && r.RecursionDesired:
		m.RecursionAvailable = true
		m.Answer = []dns.RR{rr("com. 172800 IN NS a.gtld-servers.test."), rr("com. 172800 IN NS b.gtld-servers.test.")}
	case name == "example.com." && q.Qtype == dns.TypeNS && !r.RecursionDesired:
		m.Ns = []dns.RR{
			rr("example.com. 172800 IN NS hydrogen.ns.hetzner.com."),
			rr("example.com. 172800 IN NS oxygen.ns.hetzner.com."),
			rr("example.com. 172800 IN NS helium.ns.hetzner.de."),
		}
	case name == "example.com." && q.Qtype == dns.TypeSOA:
		m.Authoritative = true
		m.Answer = []dns.RR{rr("example.com. 3600 IN SOA hydrogen.ns.hetzner.com. dns.hetzner.com. 2026010100 86400 10800 3600000 3600")}
	case name == "lame.com." && q.Qtype == dns.TypeNS && !r.RecursionDesired:
		m.Ns = []dns.RR{rr("lame.com. 172800 IN NS ns1.example.net."), rr("lame.com. 172800 IN NS ns2.example.net.")}
		m.Extra = []dns.RR{rr("ns1.example.net. 172800 IN A 192.0.2.53")}
	case name == "lame.com." && q.Qtype == dns.TypeSOA:
		m.Rcode = dns.RcodeRefused
	case name == "unregistered.com." && !r.RecursionDesired:
		m.Rcode = dns.RcodeNameError
	case name == "example.com." && q.Qtype == dns.TypeDS && !r.RecursionDesired:
		m.Authoritative = true // NODATA from the parent: no DS
	case (name == "signed.com." || name == "noaa.com.") && q.Qtype == dns.TypeNS && !r.RecursionDesired:
		m.Ns = []dns.RR{rr(name + " 172800 IN NS hydrogen.ns.hetzner.com."), rr(name + " 172800 IN NS helium.ns.hetzner.de.")}
	case (name == "signed.com." || name == "noaa.com.") && q.Qtype == dns.TypeSOA:
		m.Authoritative = true
		m.Answer = []dns.RR{rr(name + " 3600 IN SOA hydrogen.ns.hetzner.com. dns.hetzner.com. 1 86400 10800 3600000 3600")}
	case name == "signed.com." && q.Qtype == dns.TypeDS && !r.RecursionDesired:
		m.Authoritative = true
		m.Answer = []dns.RR{
			rr("signed.com. 86400 IN DS 12345 13 2 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"),
			rr("signed.com. 3600 IN DS 23456 8 2 2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824"),
		}
	case name == "noaa.com." && q.Qtype == dns.TypeDS && !r.RecursionDesired:
		// No DS and no AA bit: absence is not proven.
	default:
		m.Rcode = dns.RcodeRefused
	}
	w.WriteMsg(m)
}

func delegationClient(t *testing.T) *Client {
	addr := serve(t, delegationServer{})
	return &Client{
		Timeout:   2 * time.Second,
		Resolver:  addr,
		HostAddrs: func(ctx context.Context, host string) ([]string, error) { return []string{addr}, nil },
	}
}

func TestDelegationHetzner(t *testing.T) {
	c := delegationClient(t)
	d, err := c.Delegation(context.Background(), "Example.COM")
	if err != nil {
		t.Fatal(err)
	}
	if d.Parent != "com." || !d.Registered || len(d.Nameservers) != 3 {
		t.Fatalf("delegation = %+v", d)
	}
	if !d.Hetzner || !d.AllAuthoritative {
		t.Fatalf("hetzner=%v aa=%v (%+v)", d.Hetzner, d.AllAuthoritative, d.Nameservers)
	}
	if d.Nameservers[0].SOASerial != 2026010100 {
		t.Errorf("serial = %d", d.Nameservers[0].SOASerial)
	}
	if d.DSStatus != DSAbsent || len(d.DS) != 0 || d.SignedDelegation || d.DSError != "" {
		t.Errorf("DS: status=%q ds=%v signed=%v err=%q", d.DSStatus, d.DS, d.SignedDelegation, d.DSError)
	}
}

func TestDelegationDSPresent(t *testing.T) {
	c := delegationClient(t)
	d, err := c.Delegation(context.Background(), "signed.com")
	if err != nil {
		t.Fatal(err)
	}
	if !d.Hetzner || !d.AllAuthoritative {
		t.Fatalf("delegation = %+v", d)
	}
	if d.DSStatus != DSPresent || !d.SignedDelegation || len(d.DS) != 2 {
		t.Fatalf("DS: status=%q signed=%v ds=%+v", d.DSStatus, d.SignedDelegation, d.DS)
	}
	want := DS{KeyTag: 12345, Algorithm: 13, DigestType: 2, Digest: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
	if d.DS[0] != want || d.DS[1].KeyTag != 23456 || d.DS[1].Algorithm != 8 {
		t.Fatalf("DS = %+v", d.DS)
	}
	if d.DSTTL != 3600 { // the lowest TTL of the RRset
		t.Errorf("DS TTL = %d", d.DSTTL)
	}
}

func TestDelegationDSWithoutAAIsUnknown(t *testing.T) {
	c := delegationClient(t)
	d, err := c.Delegation(context.Background(), "noaa.com")
	if err != nil {
		t.Fatal(err)
	}
	if d.DSStatus != DSUnknown || d.SignedDelegation || !strings.Contains(d.DSError, "without the AA bit") {
		t.Fatalf("DS: status=%q signed=%v err=%q", d.DSStatus, d.SignedDelegation, d.DSError)
	}
}

func TestDelegationLameNonHetzner(t *testing.T) {
	addr := serve(t, delegationServer{})
	c := &Client{Timeout: 300 * time.Millisecond, Resolver: addr,
		HostAddrs: func(ctx context.Context, host string) ([]string, error) { return []string{addr}, nil }}
	d, err := c.Delegation(context.Background(), "lame.com")
	if err != nil {
		t.Fatal(err)
	}
	if d.Hetzner || d.AllAuthoritative || len(d.Nameservers) != 2 {
		t.Fatalf("delegation = %+v", d)
	}
	if !d.Nameservers[0].Glue || d.Nameservers[0].Addresses[0] != "192.0.2.53:53" {
		// ns1 has glue (192.0.2.53, unreachable in tests) -> error recorded
		t.Fatalf("glue not used: %+v", d.Nameservers[0])
	}
	if d.Nameservers[1].Authoritative || d.Nameservers[1].Error == "" {
		t.Fatalf("lame NS not detected: %+v", d.Nameservers[1])
	}
	// The parent refuses the DS query: reported as unknown, not an error.
	if d.DSStatus != DSUnknown || !strings.Contains(d.DSError, "REFUSED") || d.SignedDelegation {
		t.Fatalf("DS: status=%q err=%q", d.DSStatus, d.DSError)
	}
}

func TestDelegationUnregistered(t *testing.T) {
	c := delegationClient(t)
	d, err := c.Delegation(context.Background(), "unregistered.com")
	if err != nil {
		t.Fatal(err)
	}
	if d.Registered || d.Hetzner || len(d.Nameservers) != 0 || d.DSStatus != "" {
		t.Fatalf("delegation = %+v", d)
	}
}

func TestIsHetznerNS(t *testing.T) {
	for h, want := range map[string]bool{
		"hydrogen.ns.hetzner.com.": true, "Helium.NS.Hetzner.de": true,
		"ns1.example.net.": false, "ns.hetzner.com.evil.example.": false,
	} {
		if IsHetznerNS(h) != want {
			t.Errorf("IsHetznerNS(%q) != %v", h, want)
		}
	}
}

func TestCapture(t *testing.T) {
	src := fixture(t, "google-example-com.zone")
	addr := serve(t, loadFake(t, "example.com", src))
	res, err := testClient().Capture(context.Background(), "example.com", addr, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Queries != len(DefaultCaptureNames)*len(DefaultCaptureTypes) {
		t.Fatalf("queries = %d", res.Queries)
	}
	got := map[string]zonefile.RRSet{}
	for _, rs := range res.RRSets {
		got[rs.Key()] = rs
	}
	for _, k := range []string{"@/A", "@/MX", "@/TXT", "@/NS", "www/CNAME", "_dmarc/TXT", "google._domainkey/TXT",
		"s1._domainkey/CNAME", "s2._domainkey/CNAME"} {
		if _, ok := got[k]; !ok {
			t.Errorf("capture missed %s", k)
		}
	}
	if _, ok := got["www/A"]; ok {
		t.Error("capture must not follow CNAMEs")
	}
	if len(got["@/MX"].Values) != 5 {
		t.Errorf("MX = %v", got["@/MX"].Values)
	}
	if _, ok := got["em2/CNAME"]; ok {
		t.Error("names outside the list cannot be captured")
	}
	if res.Wildcard {
		t.Error("no wildcard in fixture")
	}
	if !strings.Contains(res.Zonefile, "CANNOT enumerate") || !strings.Contains(res.Zonefile, "panel") {
		t.Errorf("missing warning header:\n%s", res.Zonefile[:400])
	}
	// The capture is itself a valid zone file that verifies against the server.
	p, err := zonefile.ParseString(res.Zonefile, "example.com", zonefile.Options{})
	if err != nil {
		t.Fatal(err)
	}
	rep := testClient().Verify(context.Background(), addr, "example.com", p.RRSets, VerifyOptions{})
	if rep.Failed != 0 {
		t.Fatalf("capture does not verify: %+v", rep.Checks)
	}
}

func TestCaptureCustomNamesAndWildcard(t *testing.T) {
	addr := serve(t, loadFake(t, "example.org", "*.example.org. 300 IN A 192.0.2.7\napi 300 IN AAAA 2001:db8::7\n"))
	res, err := testClient().Capture(context.Background(), "example.org", addr, []string{"api", "API.example.org."}, []string{"aaaa"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Names) != 1 || res.Queries != 1 || len(res.RRSets) != 1 || res.RRSets[0].Values[0] != "2001:db8::7" {
		t.Fatalf("capture = %+v", res)
	}
	if !res.Wildcard || !strings.Contains(res.Zonefile, "wildcard") {
		t.Fatal("wildcard not detected")
	}
	if _, err := testClient().Capture(context.Background(), "example.org", addr, nil, []string{"BOGUS"}); err == nil {
		t.Fatal("unknown type must fail")
	}
}
