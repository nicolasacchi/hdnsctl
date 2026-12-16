// Package zonefile parses BIND zone files into RRSets in the shape the
// Hetzner Cloud API expects, and compares record values semantically.
package zonefile

import (
	"fmt"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// MaxTXTChunk is the maximum length of one TXT character-string (RFC 1035).
const MaxTXTChunk = 255

// FormatTXT renders raw TXT data as one or more quoted character-strings of
// at most 255 octets, escaping '"' and '\' and non-printable bytes.
//
// The spec only says record values follow the Hetzner record-type docs; the
// official hcloud CLI states: "TXT records format must consist of one or
// many quoted strings of 255 characters", and hcloud-go's
// zoneutil.FormatTXTRecord "splits a long string in chunks of 255
// characters, and quotes each of the chunks". This mirrors that.
func FormatTXT(data []byte) string { return FormatTXTStrings([][]byte{data}) }

// FormatTXTStrings renders TXT character-strings as quoted strings, keeping
// the boundaries between them (they matter for e.g. DNS-SD key=value
// pairs, RFC 6763 6.3). Only a string longer than 255 octets is split, into
// 255-octet chunks.
func FormatTXTStrings(parts [][]byte) string {
	if len(parts) == 0 {
		return `""`
	}
	var b strings.Builder
	first := true
	for _, data := range parts {
		for _, chunk := range chunk255(data) {
			if !first {
				b.WriteByte(' ')
			}
			first = false
			b.WriteByte('"')
			for _, c := range chunk {
				switch {
				case c == '"' || c == '\\':
					b.WriteByte('\\')
					b.WriteByte(c)
				case c < ' ' || c > '~':
					fmt.Fprintf(&b, "\\%03d", c)
				default:
					b.WriteByte(c)
				}
			}
			b.WriteByte('"')
		}
	}
	return b.String()
}

// chunk255 splits data into chunks of at most 255 octets (one empty chunk
// for empty data).
func chunk255(data []byte) [][]byte {
	if len(data) == 0 {
		return [][]byte{{}}
	}
	var out [][]byte
	for i := 0; i < len(data); i += MaxTXTChunk {
		end := i + MaxTXTChunk
		if end > len(data) {
			end = len(data)
		}
		out = append(out, data[i:end])
	}
	return out
}

// decodeEscaped decodes RFC 1035 presentation escapes (\X and \DDD), the
// form miekg/dns keeps TXT strings in.
func decodeEscaped(s string) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		if i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) {
			v := int(s[i+1]-'0')*100 + int(s[i+2]-'0')*10 + int(s[i+3]-'0')
			if v <= 255 {
				out = append(out, byte(v))
				i += 3
				continue
			}
		}
		if i+1 < len(s) {
			out = append(out, s[i+1])
			i++
		}
	}
	return out
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// ParseTXTValue returns the concatenated character-strings of a TXT value in
// presentation format: `"part1" "part2"` -> part1part2. An unquoted value is
// taken verbatim as a single string (the hcloud CLI quotes such values for
// the user, so the API may hold either form).
func ParseTXTValue(v string) ([]byte, error) {
	parts, err := ParseTXTStrings(v)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	if out == nil {
		out = []byte{}
	}
	return out, nil
}

// ParseTXTStrings returns the character-strings of a TXT value in
// presentation format: `"a=1" "b=2"` -> [a=1 b=2]. An unquoted value is one
// string, taken verbatim (spaces included).
func ParseTXTStrings(v string) ([][]byte, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return [][]byte{{}}, nil
	}
	if v[0] != '"' {
		return [][]byte{decodeEscaped(v)}, nil
	}
	var out [][]byte
	i := 0
	for i < len(v) {
		for i < len(v) && (v[i] == ' ' || v[i] == '\t') {
			i++
		}
		if i >= len(v) {
			break
		}
		if v[i] != '"' {
			// unquoted token between quoted strings
			j := i
			for j < len(v) && v[j] != ' ' && v[j] != '\t' {
				if v[j] == '\\' {
					j++
				}
				j++
			}
			if j > len(v) {
				j = len(v)
			}
			out = append(out, decodeEscaped(v[i:j]))
			i = j
			continue
		}
		j := i + 1
		for j < len(v) && v[j] != '"' {
			if v[j] == '\\' {
				j++
			}
			j++
		}
		if j >= len(v) {
			return nil, fmt.Errorf("unterminated quoted string in TXT value %q", v)
		}
		out = append(out, decodeEscaped(v[i+1:j]))
		i = j + 1
	}
	return out, nil
}

// TXTLayout returns a key of the character-string layout of a TXT value
// (strings longer than 255 octets count as split in 255-octet chunks).
// Two values with equal concatenated data but different layouts are equal
// for plan/verify; the layout is only used to report the difference.
func TXTLayout(v string) (string, error) {
	parts, err := ParseTXTStrings(v)
	if err != nil {
		return "", err
	}
	var chunks []string
	for _, p := range parts {
		for _, c := range chunk255(p) {
			chunks = append(chunks, string(c))
		}
	}
	return strings.Join(chunks, "\x00"), nil
}

// txtParts decodes the character-strings of a parsed TXT/SPF RR.
func txtParts(parts []string) [][]byte {
	out := make([][]byte, 0, len(parts))
	for _, p := range parts {
		out = append(out, decodeEscaped(p))
	}
	return out
}

// txtData returns the concatenated character-strings of a parsed TXT/SPF RR.
func txtData(parts []string) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, decodeEscaped(p)...)
	}
	return out
}

// rdata returns the presentation-format RDATA of rr (everything after the
// header), which is the API's record "value" format.
func rdata(rr dns.RR) string {
	return strings.TrimPrefix(rr.String(), rr.Header().String())
}

// APIValue renders rr as an API record value. Domain names are absolute
// with a trailing dot (spec example: `10 smtp.example.com.`); TXT
// character-strings are quoted as in the source, a string longer than 255
// octets is split into 255-octet chunks. Strings are never merged: their
// boundaries can carry meaning (DNS-SD, RFC 6763 6.3).
func APIValue(rr dns.RR) string {
	switch t := rr.(type) {
	case *dns.TXT:
		return FormatTXTStrings(txtParts(t.Txt))
	case *dns.SPF:
		return FormatTXTStrings(txtParts(t.Txt))
	}
	return rdata(rr)
}

// CanonicalRR returns the comparison key of rr's RDATA:
//   - TXT: the concatenated character-strings (quoting and 255-splitting do
//     not matter);
//   - CNAME/NS/PTR/MX/SRV/... targets: lower-case FQDN;
//   - MX: "pref target", SRV: "prio weight port target";
//   - other types: the presentation RDATA as printed by miekg/dns (which
//     normalises IP addresses), lower-cased where the type is case-insensitive.
func CanonicalRR(rr dns.RR) string {
	switch t := rr.(type) {
	case *dns.TXT:
		return string(txtData(t.Txt))
	case *dns.SPF:
		return string(txtData(t.Txt))
	case *dns.CAA:
		c := *t
		c.Tag = strings.ToLower(c.Tag)
		return rdata(&c)
	}
	c := dns.Copy(rr)
	switch t := c.(type) {
	case *dns.CNAME:
		t.Target = dns.CanonicalName(t.Target)
	case *dns.NS:
		t.Ns = dns.CanonicalName(t.Ns)
	case *dns.PTR:
		t.Ptr = dns.CanonicalName(t.Ptr)
	case *dns.MX:
		t.Mx = dns.CanonicalName(t.Mx)
	case *dns.SRV:
		t.Target = dns.CanonicalName(t.Target)
	case *dns.DNAME:
		t.Target = dns.CanonicalName(t.Target)
	case *dns.RP:
		t.Mbox = dns.CanonicalName(t.Mbox)
		t.Txt = dns.CanonicalName(t.Txt)
	case *dns.SVCB:
		t.Target = dns.CanonicalName(t.Target)
	case *dns.HTTPS:
		t.Target = dns.CanonicalName(t.Target)
	case *dns.DS, *dns.TLSA:
		return strings.ToLower(rdata(c))
	}
	return rdata(c)
}

// ParseValue parses an API/presentation value of the given type into an RR
// owned by the zone apex. Relative names in the value are resolved against
// origin (BIND semantics). TXT values are handled by ParseTXTValue so that an
// unquoted value is not split on spaces.
func ParseValue(typ, value, origin string) (dns.RR, error) {
	origin = dns.Fqdn(strings.ToLower(origin))
	typ = strings.ToUpper(typ)
	if typ == "TXT" || typ == "SPF" {
		parts, err := ParseTXTStrings(value)
		if err != nil {
			return nil, err
		}
		var txt []string
		for _, p := range parts {
			txt = append(txt, splitTXT(p)...)
		}
		return &dns.TXT{Hdr: dns.RR_Header{Name: origin, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 3600},
			Txt: txt}, nil
	}
	if _, ok := dns.StringToType[typ]; !ok {
		return nil, fmt.Errorf("unknown record type %q", typ)
	}
	line := fmt.Sprintf("@ 3600 IN %s %s\n", typ, value)
	zp := dns.NewZoneParser(strings.NewReader(line), origin, "")
	rr, ok := zp.Next()
	if err := zp.Err(); err != nil {
		return nil, fmt.Errorf("invalid %s value %q: %w", typ, value, err)
	}
	if !ok || rr == nil {
		return nil, fmt.Errorf("invalid %s value %q", typ, value)
	}
	if _, extra := zp.Next(); extra {
		return nil, fmt.Errorf("invalid %s value %q: more than one record", typ, value)
	}
	return rr, nil
}

// splitTXT splits raw data into escaped 255-octet strings (miekg form).
func splitTXT(data []byte) []string {
	if len(data) == 0 {
		return []string{""}
	}
	var out []string
	for i := 0; i < len(data); i += MaxTXTChunk {
		end := i + MaxTXTChunk
		if end > len(data) {
			end = len(data)
		}
		q := FormatTXT(data[i:end])
		out = append(out, q[1:len(q)-1])
	}
	return out
}

// CanonicalValue returns the comparison key of an API value.
func CanonicalValue(typ, value, origin string) (string, error) {
	rr, err := ParseValue(typ, value, origin)
	if err != nil {
		return "", err
	}
	return CanonicalRR(rr), nil
}

// NormalizeValue parses a value and re-renders it in the API format
// (absolute names, TXT strings quoted, long strings split at 255 octets).
func NormalizeValue(typ, value, origin string) (string, error) {
	rr, err := ParseValue(typ, value, origin)
	if err != nil {
		return "", err
	}
	return APIValue(rr), nil
}

// CanonicalSet returns the sorted, de-duplicated comparison keys of values.
func CanonicalSet(typ string, values []string, origin string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, v := range values {
		k, err := CanonicalValue(typ, v, origin)
		if err != nil {
			return nil, err
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// EqualSets reports whether two sorted key sets are equal.
func EqualSets(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
