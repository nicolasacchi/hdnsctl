package zonefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func byKey(p *Parsed) map[string]RRSet {
	m := map[string]RRSet{}
	for _, rs := range p.RRSets {
		m[rs.Key()] = rs
	}
	return m
}

func TestParseGoogleExport(t *testing.T) {
	p, err := ParseString(readFixture(t, "google-example-com.zone"), "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.RRSets) != 21 {
		for _, rs := range p.RRSets {
			t.Log(rs.Key())
		}
		t.Fatalf("got %d rrsets, want 21", len(p.RRSets))
	}
	if len(p.Dropped) != 2 {
		t.Fatalf("dropped = %+v, want SOA and apex NS", p.Dropped)
	}
	for _, d := range p.Dropped {
		switch d.Type {
		case "SOA":
			if d.Reason != ReasonSOA {
				t.Errorf("SOA reason %q", d.Reason)
			}
		case "NS":
			if d.Name != "@" || len(d.Values) != 4 || !strings.Contains(d.Values[0], "googledomains.com.") {
				t.Errorf("apex NS dropped = %+v", d)
			}
		default:
			t.Errorf("unexpected dropped %+v", d)
		}
	}
	m := byKey(p)
	if mx := m["@/MX"]; len(mx.Values) != 5 || mx.TTL != 300 {
		t.Fatalf("MX = %+v", mx)
	}
	if v := m["www/CNAME"].Values; len(v) != 1 || v[0] != "example.com." {
		t.Fatalf("www CNAME = %v", v)
	}
	dkim := m["google._domainkey/TXT"].Values[0]
	if strings.Count(dkim, `"`) != 2 || len(dkim) < 230 {
		t.Fatalf("1024-bit DKIM should be one quoted string: %s", dkim)
	}
	long := m["selector1._domainkey/TXT"].Values[0]
	if strings.Count(long, `"`) != 4 {
		t.Fatalf(">255 TXT must be split in two quoted strings: %s", long)
	}
	data, err := ParseTXTValue(long)
	if err != nil || len(data) <= 255 || !strings.HasPrefix(string(data), "v=DKIM1; k=rsa; p=MIIB") {
		t.Fatalf("long TXT round trip: %d bytes, err %v", len(data), err)
	}
	for _, k := range []string{"s1._domainkey/CNAME", "s2._domainkey/CNAME", "em1._domainkey/CNAME", "_dmarc/TXT", "@/TXT", "@/A"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing %s", k)
		}
	}
	if len(p.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", p.Warnings)
	}
}

func TestParseNullMX(t *testing.T) {
	p, err := ParseString(readFixture(t, "google-example-org.zone"), "example.org.", Options{})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(p)
	if v := m["@/MX"].Values; len(v) != 1 || v[0] != "0 ." {
		t.Fatalf("null MX = %v", v)
	}
	if len(p.RRSets) != 5 {
		t.Fatalf("got %d rrsets, want 5 (A, MX, TXT, _dmarc TXT, www CNAME)", len(p.RRSets))
	}
}

// The same zone written with $ORIGIN/$TTL, relative names, upper case, other
// TXT splitting and '@' targets must be semantically identical.
func TestVariantIsSemanticallyEqual(t *testing.T) {
	a, err := ParseString(readFixture(t, "google-example-com.zone"), "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseString(readFixture(t, "example-com-variant.zone"), "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	ma, mb := byKey(a), byKey(b)
	if len(ma) != len(mb) {
		t.Fatalf("rrset count differs: %d vs %d", len(ma), len(mb))
	}
	for k, ra := range ma {
		rb, ok := mb[k]
		if !ok {
			t.Errorf("variant lacks %s", k)
			continue
		}
		sa, err := CanonicalSet(ra.Type, ra.Values, "example.com")
		if err != nil {
			t.Fatal(err)
		}
		sb, err := CanonicalSet(rb.Type, rb.Values, "example.com")
		if err != nil {
			t.Fatal(err)
		}
		if !EqualSets(sa, sb) {
			t.Errorf("%s differs:\n %v\n %v", k, sa, sb)
		}
		if ra.TTL != rb.TTL {
			t.Errorf("%s TTL %d vs %d", k, ra.TTL, rb.TTL)
		}
	}
}

func TestDefaultTTLRules(t *testing.T) {
	cases := []struct {
		name string
		file string
		opts Options
		want map[string]uint32
		warn bool
	}{
		{"no TTL anywhere uses built-in default", "www IN A 192.0.2.1\n", Options{}, map[string]uint32{"www/A": 3600}, false},
		{"no TTL anywhere uses option", "www IN A 192.0.2.1\n", Options{DefaultTTL: 600}, map[string]uint32{"www/A": 600}, false},
		{"$TTL directive wins over option", "$TTL 120\nwww IN A 192.0.2.1\n", Options{DefaultTTL: 600}, map[string]uint32{"www/A": 120}, false},
		{"$TTL with units", "$TTL 1h\nwww IN A 192.0.2.1\n", Options{}, map[string]uint32{"www/A": 3600}, false},
		{"explicit TTL wins", "$TTL 120\nwww 900 IN A 192.0.2.1\n", Options{}, map[string]uint32{"www/A": 900}, false},
		{"previous record TTL is inherited without $TTL", "a 700 IN A 192.0.2.1\nb IN A 192.0.2.2\n", Options{}, map[string]uint32{"a/A": 700, "b/A": 700}, false},
		{"$TTL is not overridden by explicit TTLs", "$TTL 120\na 700 IN A 192.0.2.1\nb IN A 192.0.2.2\n", Options{}, map[string]uint32{"a/A": 700, "b/A": 120}, false},
		{"mixed TTLs in one rrset use the lowest", "a 700 IN A 192.0.2.1\na 300 IN A 192.0.2.2\n", Options{}, map[string]uint32{"a/A": 300}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParseString(tc.file, "example.com", tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			m := byKey(p)
			for k, want := range tc.want {
				if m[k].TTL != want {
					t.Errorf("%s TTL = %d, want %d", k, m[k].TTL, want)
				}
			}
			if (len(p.Warnings) > 0) != tc.warn {
				t.Errorf("warnings = %v", p.Warnings)
			}
		})
	}
}

func TestDirectiveTTLReported(t *testing.T) {
	p, err := ParseString("$TTL 2h\n@ IN A 192.0.2.1\n", "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if p.DirectiveTTL == nil || *p.DirectiveTTL != 7200 {
		t.Fatalf("DirectiveTTL = %v", p.DirectiveTTL)
	}
}

func TestKeepSOAAndApexNS(t *testing.T) {
	src := readFixture(t, "google-example-org.zone")
	p, err := ParseString(src, "example.org", Options{KeepSOA: true, KeepApexNS: true})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(p)
	if _, ok := m["@/SOA"]; !ok {
		t.Error("SOA not kept")
	}
	if len(m["@/NS"].Values) != 4 {
		t.Error("apex NS not kept")
	}
	if len(p.Dropped) != 0 {
		t.Errorf("dropped = %+v", p.Dropped)
	}
}

func TestNonApexNSIsKept(t *testing.T) {
	p, err := ParseString("sub 300 IN NS ns1.example.net.\n@ 300 IN NS ns1.example.net.\n", "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(p)
	if _, ok := m["sub/NS"]; !ok {
		t.Fatal("delegation NS for a subdomain must be kept")
	}
	if _, ok := m["@/NS"]; ok {
		t.Fatal("apex NS must be dropped by default")
	}
}

func TestUnsupportedAndErrors(t *testing.T) {
	p, err := ParseString("@ 300 IN SPF \"v=spf1 -all\"\n@ 300 IN NAPTR 100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:info@example.com!\" .\n", "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Unsupported) != 2 || len(p.RRSets) != 0 {
		t.Fatalf("unsupported = %+v rrsets = %+v", p.Unsupported, p.RRSets)
	}
	if _, err := ParseString("www.example.net. 300 IN A 192.0.2.1\n", "example.com", Options{}); err == nil {
		t.Error("out-of-zone record must fail")
	}
	if _, err := ParseString("$INCLUDE /etc/hostname\n", "example.com", Options{}); err == nil {
		t.Error("$INCLUDE must be refused")
	}
	if _, err := ParseString("www 300 IN A not-an-ip\n", "example.com", Options{}); err == nil {
		t.Error("bad rdata must fail")
	}
	if _, err := ParseString("www 300 CH A 192.0.2.1\n", "example.com", Options{}); err == nil {
		t.Error("non-IN class must fail")
	}
}

func TestCNAMEConflictWarning(t *testing.T) {
	p, err := ParseString("www 300 IN CNAME example.org.\nwww 300 IN A 192.0.2.1\n", "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Warnings) == 0 {
		t.Fatal("expected CNAME conflict warning")
	}
}

func TestDuplicateValuesCollapsed(t *testing.T) {
	p, err := ParseString("@ 300 IN TXT \"a\" \"b\"\n@ 300 IN TXT \"ab\"\n", "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	// Equal concatenated data is one value; the first spelling is kept.
	if v := byKey(p)["@/TXT"].Values; len(v) != 1 || v[0] != `"a" "b"` {
		t.Fatalf("values = %v", v)
	}
}

// Regression: multi-string TXT used to be merged into one string
// ("path=/" "u=admin" -> "path=/u=admin"), changing DNS-SD data.
func TestTXTStringBoundariesPreserved(t *testing.T) {
	long := strings.Repeat("k", 300)
	p, err := ParseString("_http._tcp 300 IN TXT \"path=/\" \"u=admin\"\nlong 300 IN TXT \""+long+"\"\n", "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(p)
	if v := m["_http._tcp/TXT"].Values; len(v) != 1 || v[0] != `"path=/" "u=admin"` {
		t.Fatalf("multi-string TXT = %v", v)
	}
	if v := m["long/TXT"].Values; len(v) != 1 || v[0] != `"`+long[:255]+`" "`+long[255:]+`"` {
		t.Fatalf("long TXT = %v", v)
	}
	// Comparison stays by concatenated data (no false diffs) ...
	a, _ := CanonicalValue("TXT", `"path=/" "u=admin"`, "example.com")
	b, _ := CanonicalValue("TXT", `"path=/u=admin"`, "example.com")
	if a != b {
		t.Fatalf("canonical keys differ: %q %q", a, b)
	}
	// ... while the layout tells the boundaries apart.
	la, _ := TXTLayout(`"path=/" "u=admin"`)
	lb, _ := TXTLayout(`"path=/u=admin"`)
	lc, _ := TXTLayout(`"path=/"   "u=admin"`)
	if la == lb || la != lc {
		t.Fatalf("layouts: %q %q %q", la, lb, lc)
	}
	// A single long string and its 255-octet split have the same layout.
	l1, _ := TXTLayout(FormatTXT([]byte(long)))
	l2, _ := TXTLayout(`"` + long[:255] + `" "` + long[255:] + `"`)
	if l1 != l2 {
		t.Fatal("255-octet split must not change the layout")
	}
	if n, err := NormalizeValue("TXT", `"a=1" "b=2"`, "example.com"); err != nil || n != `"a=1" "b=2"` {
		t.Fatalf("NormalizeValue = %q %v", n, err)
	}
}

func TestSPFGlueWarning(t *testing.T) {
	p, err := ParseString("@ 300 IN TXT v=spf1 -all\n", "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if v := byKey(p)["@/TXT"].Values; len(v) != 1 || v[0] != `"v=spf1" "-all"` {
		t.Fatalf("values = %v", v)
	}
	if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], `"v=spf1-all"`) {
		t.Fatalf("warnings = %v", p.Warnings)
	}
	for _, ok := range []string{
		`@ 300 IN TXT "v=spf1 a mx" " include:example.net -all"`,
		`@ 300 IN TXT "v=spf1 -all"`,
		`@ 300 IN TXT "path=/" "u=admin"`,
	} {
		p, err := ParseString(ok+"\n", "example.com", Options{})
		if err != nil || len(p.Warnings) != 0 {
			t.Errorf("%s: warnings %v err %v", ok, p.Warnings, err)
		}
	}
}

// Regression: TTLs the API rejects (and names repeating the zone) used to
// pass plan and fail half-way through apply.
func TestCheckAPI(t *testing.T) {
	bad := "a 0 IN A 192.0.2.1\nb 30 IN A 192.0.2.2\nc 3000000000 IN A 192.0.2.3\nexample.com 300 IN A 192.0.2.4\nok 60 IN A 192.0.2.5\n"
	p, err := ParseString(bad, "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	err = p.CheckAPI()
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"a/A: TTL 0", "b/A: TTL 30", "c/A: TTL 3000000000", "example.com/A: the name ends with the zone name", "4 RRSet(s)"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "ok/A") {
		t.Errorf("TTL 60 is valid: %v", err)
	}
	found := false
	for _, w := range p.Warnings {
		found = found || strings.Contains(w, "missing trailing dot")
	}
	if !found {
		t.Errorf("parse warnings lack the name hint: %v", p.Warnings)
	}
	// --default-ttl below the minimum is caught when it is used.
	p, _ = ParseString("d IN A 192.0.2.1\n", "example.com", Options{DefaultTTL: 10})
	if err := p.CheckAPI(); err == nil || !strings.Contains(err.Error(), "d/A: TTL 10") {
		t.Fatalf("default TTL 10: %v", err)
	}
	p, _ = ParseString(readFixture(t, "google-example-com.zone"), "example.com", Options{})
	if err := p.CheckAPI(); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if CheckTTL("TTL", 59) == nil || CheckTTL("TTL", 2147483648) == nil || CheckTTL("TTL", 2147483647) != nil {
		t.Fatal("CheckTTL bounds")
	}
}

func TestFormatAndParseTXT(t *testing.T) {
	cases := []string{"", "v=spf1 -all", `quote " and backslash \ inside`, strings.Repeat("x", 600), "tab\there"}
	for _, c := range cases {
		f := FormatTXT([]byte(c))
		got, err := ParseTXTValue(f)
		if err != nil {
			t.Fatalf("%q: %v", c, err)
		}
		if string(got) != c {
			t.Errorf("round trip %q -> %s -> %q", c, f, got)
		}
	}
	long := FormatTXT([]byte(strings.Repeat("a", 600)))
	if long != `"`+strings.Repeat("a", 255)+`" "`+strings.Repeat("a", 255)+`" "`+strings.Repeat("a", 90)+`"` {
		t.Errorf("600-char TXT split wrong: %s", long)
	}
	if _, err := ParseTXTValue(`"unterminated`); err == nil {
		t.Error("unterminated quote must fail")
	}
	// unquoted values are taken verbatim (not split on spaces)
	got, _ := ParseTXTValue("v=spf1 include:example.net -all")
	if string(got) != "v=spf1 include:example.net -all" {
		t.Errorf("unquoted = %q", got)
	}
}

func TestCanonicalValue(t *testing.T) {
	eq := []struct{ typ, a, b string }{
		{"TXT", `"v=spf1 -all"`, `v=spf1 -all`},
		{"TXT", `"abc" "def"`, `"abcdef"`},
		{"MX", "10 Mail.Example.COM.", "10 mail.example.com."},
		{"MX", "10 mail", "10 mail.example.com."}, // relative to origin
		{"CNAME", "@", "example.com."},
		{"CNAME", "WWW.example.org.", "www.example.org."},
		{"AAAA", "2001:db8:0:0::1", "2001:db8::1"},
		{"SRV", "10 5 443 Host.Example.org.", "10 5 443 host.example.org."},
		{"CAA", `0 ISSUE "letsencrypt.org"`, `0 issue "letsencrypt.org"`},
		{"MX", "0 .", "0 ."},
	}
	for _, c := range eq {
		ka, err := CanonicalValue(c.typ, c.a, "example.com")
		if err != nil {
			t.Fatalf("%s %q: %v", c.typ, c.a, err)
		}
		kb, err := CanonicalValue(c.typ, c.b, "example.com")
		if err != nil {
			t.Fatalf("%s %q: %v", c.typ, c.b, err)
		}
		if ka != kb {
			t.Errorf("%s: %q (%s) != %q (%s)", c.typ, c.a, ka, c.b, kb)
		}
	}
	ne := []struct{ typ, a, b string }{
		{"MX", "10 mail.example.com.", "20 mail.example.com."},
		{"MX", "10 mail.example.com", "10 mail.example.com."}, // relative != absolute
		{"TXT", `"a b"`, `"ab"`},
		{"CAA", `0 issue "LetsEncrypt.org"`, `0 issue "letsencrypt.org"`},
	}
	for _, c := range ne {
		ka, _ := CanonicalValue(c.typ, c.a, "example.com")
		kb, _ := CanonicalValue(c.typ, c.b, "example.com")
		if ka == kb {
			t.Errorf("%s: %q and %q must differ", c.typ, c.a, c.b)
		}
	}
}

func TestRelName(t *testing.T) {
	ok := map[string]string{
		"@": "@", "": "@", "example.com": "@", "Example.COM.": "@",
		"www": "www", "WWW.example.com": "www", "www.example.com.": "www",
		"_dmarc": "_dmarc", "s1._domainkey.example.com.": "s1._domainkey", "*": "*",
	}
	for in, want := range ok {
		got, err := RelName(in, "example.com")
		if err != nil || got != want {
			t.Errorf("RelName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := RelName("www.example.org.", "example.com"); err == nil {
		t.Error("absolute name outside the zone must fail")
	}
	if AbsName("@", "example.com.") != "example.com." || AbsName("www", "example.com") != "www.example.com." {
		t.Error("AbsName")
	}
}

func TestParseTTL(t *testing.T) {
	cases := map[string]uint32{"300": 300, "1h": 3600, "1h30m": 5400, "1d": 86400, "1w": 604800, "2H": 7200}
	for in, want := range cases {
		got, ok := ParseTTL(in)
		if !ok || got != want {
			t.Errorf("ParseTTL(%q) = %d,%v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "h", "1x", "-5"} {
		if _, ok := ParseTTL(bad); ok {
			t.Errorf("ParseTTL(%q) should fail", bad)
		}
	}
}

func TestRenderRoundTrip(t *testing.T) {
	p, err := ParseString(readFixture(t, "google-example-com.zone"), "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	ttl := uint32(300)
	out := Render("example.com", &ttl, p.RRSets)
	if !strings.HasPrefix(out, "$ORIGIN example.com.\n$TTL 300\n") {
		t.Fatalf("render header: %q", out[:40])
	}
	q, err := ParseString(out, "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(q.RRSets) != len(p.RRSets) {
		t.Fatalf("round trip lost rrsets: %d vs %d", len(q.RRSets), len(p.RRSets))
	}
	for i := range p.RRSets {
		if strings.Join(p.RRSets[i].Values, "|") != strings.Join(q.RRSets[i].Values, "|") {
			t.Errorf("%s changed in round trip", p.RRSets[i].Key())
		}
	}
}
