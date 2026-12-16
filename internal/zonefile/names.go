package zonefile

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// NormalizeZone lower-cases a zone name and strips the trailing dot, which is
// the form the API wants: "The name must be in lower case and must not end
// with a dot."
func NormalizeZone(z string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(z)), ".")
}

// RelName converts user input to an API RRSet name relative to zone, with
// "@" for the apex. Spec: "The name must be in lower case, and must not end
// with a dot or the Zone name. [...] For the Zone apex, use `@`."
//
// Accepted inputs (zone example.com): "@", "", "example.com",
// "example.com.", "www", "www.example.com", "www.example.com.".
// A trailing-dot name outside the zone is an error.
func RelName(input, zone string) (string, error) {
	zone = NormalizeZone(zone)
	n := strings.ToLower(strings.TrimSpace(input))
	if n == "" || n == "@" || n == zone || n == zone+"." {
		return "@", nil
	}
	if strings.HasSuffix(n, ".") {
		abs := n
		if !dns.IsSubDomain(zone+".", abs) {
			return "", fmt.Errorf("name %q is not inside zone %s", input, zone)
		}
		return strings.TrimSuffix(abs, "."+zone+"."), nil
	}
	if strings.HasSuffix(n, "."+zone) {
		return strings.TrimSuffix(n, "."+zone), nil
	}
	if _, ok := dns.IsDomainName(n + "." + zone + "."); !ok {
		return "", fmt.Errorf("invalid record name %q", input)
	}
	return n, nil
}

// AbsName returns the FQDN (trailing dot) of a relative API name.
func AbsName(rel, zone string) string {
	zone = NormalizeZone(zone)
	if rel == "@" || rel == "" {
		return zone + "."
	}
	return strings.ToLower(rel) + "." + zone + "."
}

// relFromFQDN converts an absolute owner inside origin (FQDN, lower-case) to
// the API form.
func relFromFQDN(owner, origin string) string {
	if owner == origin {
		return "@"
	}
	return strings.TrimSuffix(owner, "."+origin)
}
