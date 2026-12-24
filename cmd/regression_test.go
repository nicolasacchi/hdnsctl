package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/nicolasacchi/hdnsctl/internal/dnsq"
	"github.com/nicolasacchi/hdnsctl/internal/dnstest"
	"github.com/nicolasacchi/hdnsctl/internal/hcloud"
)

// TTLs outside 60..2147483647 and names ending with the zone name used to
// pass plan; apply then deleted/updated RRSets before the API refused a
// create, leaving the zone half-applied.
func TestInvalidTTLAndNameFailBeforeAnyRequest(t *testing.T) {
	s := newAPI(t)
	s.AddRRSet("example.com", "old", "TXT", hcloud.Ptr(300), `"bye"`)
	s.AddRRSet("example.com", "www", "A", hcloud.Ptr(300), "192.0.2.1")
	e := apiEnv(s)
	short := writeTemp(t, "www 300 IN A 192.0.2.2\nshort 30 IN A 192.0.2.3\n")
	huge := writeTemp(t, "www 3000000000 IN A 192.0.2.2\n")
	dupZone := writeTemp(t, "a 300 IN A 192.0.2.1\nexample.com 300 IN A 192.0.2.2\n")
	noTTL := writeTemp(t, "www IN A 192.0.2.2\n")
	dirTTL := writeTemp(t, "$TTL 30\n")
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"plan", "example.com", "-f", short, "--prune"}, "short/A: TTL 30"},
		{[]string{"apply", "example.com", "-f", short, "--prune", "--yes"}, "short/A: TTL 30"},
		{[]string{"apply", "example.com", "-f", huge, "--yes"}, "TTL 3000000000"},
		{[]string{"plan", "example.com", "-f", short, "--empty"}, "short/A: TTL 30"},
		{[]string{"apply", "example.com", "-f", dupZone, "--prune", "--yes"}, "example.com/A: the name ends with the zone name"},
		{[]string{"apply", "example.com", "-f", noTTL, "--default-ttl", "10", "--yes"}, "--default-ttl 10"},
		{[]string{"zones", "create", "example.org", "--from-file", short, "--dry-run"}, "short/A: TTL 30"},
		{[]string{"zones", "create", "example.org", "--from-file", dirTTL}, "$TTL (the zone default TTL) 30"},
		{[]string{"zones", "create", "example.org", "--ttl", "30"}, "--ttl 30"},
		{[]string{"zones", "import", "example.com", short, "--yes"}, "short/A: TTL 30"},
		{[]string{"records", "set", "example.com", "www", "A", "--value", "192.0.2.9", "--ttl", "30"}, "--ttl 30"},
		{[]string{"records", "add", "example.com", "www", "A", "--value", "192.0.2.9", "--ttl", "0"}, "--ttl 0"},
	}
	for _, c := range cases {
		r := run(t, runOpts{env: e}, c.args...)
		if r.code != 1 || !strings.Contains(r.err, c.want) {
			t.Errorf("%v: exit %d, want 1 with %q\n%s", c.args, r.code, c.want, r.all())
		}
	}
	if n := len(s.MutatingRequests()); n != 0 {
		t.Fatalf("%d mutating requests sent", n)
	}
	if s.RRSet("example.com", "old", "TXT") == nil {
		t.Fatal("old/TXT was deleted")
	}
}

// The mock enforces the spec's TTL bounds, so a client bug cannot hide.
func TestMockRejectsOutOfRangeTTL(t *testing.T) {
	s := newAPI(t)
	c := hcloud.New(tok, hcloud.WithEndpoint(s.Endpoint()))
	ctx := context.Background()
	recs := []hcloud.Record{{Value: "192.0.2.1"}}
	if _, _, err := c.CreateRRSet(ctx, "example.com", hcloud.RRSetCreateOpts{Name: "a", Type: "A", TTL: hcloud.Ptr(30), Records: recs}); !hcloud.HasStatus(err, 422) {
		t.Errorf("POST rrsets ttl 30: %v", err)
	}
	if _, err := c.AddRRSetRecords(ctx, "example.com", "a", "A", hcloud.Ptr(2147483648), recs); !hcloud.HasStatus(err, 422) {
		t.Errorf("add_records ttl 2^31: %v", err)
	}
	if _, err := c.ChangeZoneTTL(ctx, "example.com", 59); !hcloud.HasStatus(err, 422) {
		t.Errorf("zone change_ttl 59: %v", err)
	}
	if _, _, err := c.CreateZone(ctx, hcloud.CreateZoneOpts{Name: "example.org", Mode: "primary", RRSets: []hcloud.RRSetCreateOpts{{Name: "a", Type: "A", TTL: hcloud.Ptr(10), Records: recs}}}); !hcloud.HasStatus(err, 422) {
		t.Errorf("POST zones rrsets[].ttl 10: %v", err)
	}
	if _, _, err := c.CreateZone(ctx, hcloud.CreateZoneOpts{Name: "example.org", Mode: "primary", TTL: hcloud.Ptr(0)}); !hcloud.HasStatus(err, 422) {
		t.Errorf("POST zones ttl 0: %v", err)
	}
}

func poolFile(t *testing.T, n int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "pool 300 IN A 203.0.113.%d\n", i)
	}
	return writeTemp(t, b.String())
}

// set_records/add_records/remove_records accept at most 50 records: an
// update of a larger RRSet used to plan cleanly and fail with 422.
func TestMoreThan50RecordsAreBatched(t *testing.T) {
	s := newAPI(t)
	s.AddRRSet("example.com", "pool", "A", hcloud.Ptr(300), "192.0.2.1")
	r := run(t, runOpts{env: apiEnv(s)}, "apply", "example.com", "-f", poolFile(t, 51), "--yes")
	if r.code != 0 {
		t.Fatalf("apply: %d\n%s", r.code, r.all())
	}
	var sizes []string
	for _, m := range s.MutatingRequests() {
		var body struct {
			TTL     *int            `json:"ttl"`
			Records []hcloud.Record `json:"records"`
		}
		json.Unmarshal(m.Body, &body)
		if len(body.Records) > hcloud.MaxRecordsPerAction {
			t.Errorf("%s sent %d records", m.Path, len(body.Records))
		}
		if strings.HasSuffix(m.Path, "/add_records") && (body.TTL == nil || *body.TTL != 300) {
			t.Errorf("add_records must carry the live TTL: %s", m.Body)
		}
		sizes = append(sizes, fmt.Sprintf("%s:%d", m.Path[strings.LastIndex(m.Path, "/")+1:], len(body.Records)))
	}
	if strings.Join(sizes, " ") != "add_records:50 add_records:1 remove_records:1" {
		t.Fatalf("requests = %v", sizes)
	}
	if got := s.RRSet("example.com", "pool", "A"); len(got.Records) != 51 {
		t.Fatalf("pool has %d records", len(got.Records))
	}
	r = run(t, runOpts{env: apiEnv(s)}, "plan", "example.com", "-f", poolFile(t, 51), "--detailed-exitcode")
	if r.code != 0 {
		t.Fatalf("plan after apply: %d\n%s", r.code, r.all())
	}

	// records set / add / remove batch the same way.
	s.ResetRequests()
	var vals []string
	for i := 1; i <= 60; i++ {
		vals = append(vals, "--value", fmt.Sprintf("198.51.100.%d", i))
	}
	r = run(t, runOpts{env: apiEnv(s)}, append([]string{"records", "add", "example.com", "big", "A", "--ttl", "300"}, vals...)...)
	if r.code != 0 || len(s.MutatingRequests()) != 2 || len(s.RRSet("example.com", "big", "A").Records) != 60 {
		t.Fatalf("records add: %d %d\n%s", r.code, len(s.MutatingRequests()), r.all())
	}
	r = run(t, runOpts{env: apiEnv(s)}, append([]string{"records", "remove", "example.com", "big", "A", "--yes"}, vals[:110]...)...)
	if r.code != 0 || len(s.MutatingRequests()) != 4 || len(s.RRSet("example.com", "big", "A").Records) != 5 {
		t.Fatalf("records remove: %d %d\n%s", r.code, len(s.MutatingRequests()), r.all())
	}
	r = run(t, runOpts{env: apiEnv(s)}, append([]string{"records", "set", "example.com", "big", "A", "--yes"}, vals...)...)
	if r.code != 0 || len(s.RRSet("example.com", "big", "A").Records) != 60 {
		t.Fatalf("records set: %d\n%s", r.code, r.all())
	}
	for _, m := range s.MutatingRequests() {
		if strings.HasSuffix(m.Path, "/set_records") {
			t.Fatalf("set_records sent for 60 values")
		}
	}
}

// --keep-apex-ns / --keep-soa disabled the injection without checking the
// import rules; the dry run passed and the real import failed with 422.
func TestImportKeepFlagsCheckImportRules(t *testing.T) {
	s := newAPI(t)
	e := apiEnv(s)
	r := run(t, runOpts{env: e}, "zones", "import", "example.com", fx("google-example-com.zone"), "--keep-apex-ns", "--dry-run")
	if r.code != 1 || !strings.Contains(r.err, "lack the assigned Hetzner nameservers hydrogen.ns.hetzner.com.") {
		t.Fatalf("--keep-apex-ns dry run: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: e}, "zones", "import", "example.com", writeTemp(t, "www 300 IN A 192.0.2.1\n"), "--keep-soa", "--yes")
	if r.code != 1 || !strings.Contains(r.err, "--keep-soa: the file has no SOA") {
		t.Fatalf("--keep-soa without SOA: %d\n%s", r.code, r.all())
	}
	if n := len(s.MutatingRequests()); n != 0 {
		t.Fatalf("%d mutating requests", n)
	}
	ok := writeTemp(t, `@ 3600 IN NS hydrogen.ns.hetzner.com.
@ 3600 IN NS Oxygen.ns.hetzner.com.
@ 3600 IN NS helium.ns.hetzner.de.
@ 3600 IN NS ns2.example.net.
www 300 IN A 192.0.2.1
`)
	r = run(t, runOpts{env: e}, "zones", "import", "example.com", ok, "--keep-apex-ns", "--yes")
	if r.code != 0 || len(s.RRSet("example.com", "@", "NS").Records) != 4 {
		t.Fatalf("--keep-apex-ns with the assigned NS: %d\n%s", r.code, r.all())
	}
}

// The import preview ignored two import rules: any change-protected RRSet
// makes import_zonefile fail, and $TTL becomes the zone default TTL.
func TestImportPreviewShowsProtectionAndZoneTTL(t *testing.T) {
	s := newAPI(t)
	s.AddRRSet("example.com", "www", "A", hcloud.Ptr(300), "192.0.2.2")
	s.SetRRSetProtection("example.com", "www", "A", true)
	e := apiEnv(s)
	f := writeTemp(t, "$TTL 300\nwww 300 IN A 192.0.2.2\nnew 300 IN A 192.0.2.3\n")
	for _, extra := range [][]string{{"--dry-run"}, {"--yes"}} {
		r := run(t, runOpts{env: agentEnv(s)}, append([]string{"zones", "import", "example.com", f}, extra...)...)
		if r.code != 1 {
			t.Fatalf("%v: exit %d\n%s", extra, r.code, r.all())
		}
		env := envelope(t, r.out)
		if !strings.Contains(env["error"].(string), "www/A is change-protected") {
			t.Fatalf("%v: envelope = %v", extra, env)
		}
	}
	if n := len(s.MutatingRequests()); n != 0 {
		t.Fatalf("%d mutating requests", n)
	}
	s.SetRRSetProtection("example.com", "www", "A", false)
	r := run(t, runOpts{env: agentEnv(s)}, "zones", "import", "example.com", f, "--dry-run")
	data := envelope(t, r.out)["data"].(map[string]any)
	change, _ := data["zone_default_ttl_change"].(map[string]any)
	if r.code != 0 || change == nil || change["from"] != 3600.0 || change["to"] != 300.0 {
		t.Fatalf("zone TTL change not shown: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: e}, "zones", "import", "example.com", f, "--dry-run")
	if !strings.Contains(r.out, "Zone default TTL: 3600 -> 300") {
		t.Fatalf("table preview:\n%s", r.out)
	}
	r = run(t, runOpts{env: e}, "zones", "import", "example.com", f, "--yes")
	if r.code != 0 {
		t.Fatalf("import: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: e}, "zones", "get", "example.com", "-o", "json")
	if !strings.Contains(r.out, `"ttl":300`) {
		t.Fatalf("the mock must apply $TTL as the zone TTL:\n%s", r.out)
	}
}

// records set replaced (removed) live values in agent mode without --yes,
// while apply refused the same change.
func TestRecordsSetRemovingValuesNeedsYes(t *testing.T) {
	s := newAPI(t)
	s.AddRRSet("example.com", "@", "MX", hcloud.Ptr(300),
		"1 aspmx.l.example.net.", "10 alt1.aspmx.l.example.net.", "10 alt2.aspmx.l.example.net.",
		"20 alt3.aspmx.l.example.net.", "20 alt4.aspmx.l.example.net.")
	r := run(t, runOpts{env: agentEnv(s)}, "records", "set", "example.com", "@", "MX", "--value", "10 mx.example.net.")
	if r.code != 1 || len(s.MutatingRequests()) != 0 {
		t.Fatalf("agent without --yes: %d %d\n%s", r.code, len(s.MutatingRequests()), r.all())
	}
	env := envelope(t, r.out)
	if !strings.Contains(env["error"].(string), "replace the records of @/MX") || !strings.Contains(env["hint"].(string), "approve") {
		t.Fatalf("envelope = %v", env)
	}
	r = run(t, runOpts{env: agentEnv(s)}, "records", "set", "example.com", "@", "MX", "--value", "10 mx.example.net.", "--yes")
	data := envelope(t, r.out)["data"].(map[string]any)
	if r.code != 0 || len(data["removed"].([]any)) != 5 || len(data["old_values"].([]any)) != 5 {
		t.Fatalf("with --yes: %d\n%s", r.code, r.all())
	}
	if got := s.RRSet("example.com", "@", "MX"); len(got.Records) != 1 {
		t.Fatalf("MX = %+v", got.Records)
	}
}

// --expect-hetzner passed when the Hetzner nameservers do not serve the
// zone (lame delegation).
func TestDelegationExpectHetznerFailsWhenLame(t *testing.T) {
	parent := dnstest.Serve(t, dnstest.LoadZone(t, ".", `
com. 172800 IN NS a.gtld-servers.test.
example.com. 3600 IN NS hydrogen.ns.hetzner.com.
example.com. 3600 IN NS oxygen.ns.hetzner.com.
example.com. 3600 IN NS helium.ns.hetzner.de.
`))
	lame := dnstest.Serve(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		w.WriteMsg(m)
	}))
	setup := func(a *App) {
		a.dnsHook = func(c *dnsq.Client) {
			c.HostAddrs = func(ctx context.Context, host string) ([]string, error) {
				if strings.Contains(host, "hetzner") {
					return []string{lame}, nil
				}
				return []string{parent}, nil
			}
		}
	}
	r := run(t, runOpts{setup: setup, env: map[string]string{"HDNSCTL_AGENT_MODE": "1"}}, "delegation", "example.com", "--resolver", parent, "--expect-hetzner")
	if r.code != 1 {
		t.Fatalf("exit %d\n%s", r.code, r.all())
	}
	env := envelope(t, r.out)
	if env["success"] != false || !strings.Contains(env["error"].(string), "lame delegation") || !strings.Contains(env["error"].(string), "helium.ns.hetzner.de") {
		t.Fatalf("envelope = %v", env)
	}
	// Without --expect-hetzner it is a report, not a failure.
	r = run(t, runOpts{setup: setup}, "delegation", "example.com", "--resolver", parent)
	if r.code != 0 || !strings.Contains(r.out, "All NS authoritative: false") {
		t.Fatalf("without flag: %d\n%s", r.code, r.all())
	}
}

// referralServer answers like a standard authoritative server for
// example.com that delegates sub.example.com: AA for its own data, a
// referral (AA=0, NS in authority, glue in additional) at or below the cut.
func referralServer(t *testing.T) string {
	return dnstest.Serve(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		qn := dns.CanonicalName(q.Name)
		ns, _ := dns.NewRR("sub.example.com. 3600 IN NS ns1.sub.example.com.")
		glue, _ := dns.NewRR("ns1.sub.example.com. 3600 IN A 192.0.2.53")
		if dns.IsSubDomain("sub.example.com.", qn) {
			m.Ns = []dns.RR{ns}
			m.Extra = []dns.RR{glue}
		} else {
			m.Authoritative = true
			if qn == "example.com." && q.Qtype == dns.TypeA {
				a, _ := dns.NewRR("example.com. 300 IN A 192.0.2.10")
				m.Answer = []dns.RR{a}
			}
		}
		w.WriteMsg(m)
	}))
}

// verify reported every in-zone delegation as not-authoritative.
func TestVerifyInZoneDelegation(t *testing.T) {
	addr := referralServer(t)
	f := writeTemp(t, "@ 300 IN A 192.0.2.10\nsub 3600 IN NS ns1.sub.example.com.\nns1.sub 3600 IN A 192.0.2.53\nwww.sub 300 IN A 192.0.2.80\n")
	r := run(t, runOpts{}, "verify", "example.com", "-f", f, "--server", addr)
	if r.code != 0 || !strings.Contains(r.out, "3 ok, 0 failed, 1 below a zone cut") {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	// A wrong delegation is still a failure.
	bad := writeTemp(t, "sub 3600 IN NS ns9.example.net.\n")
	r = run(t, runOpts{}, "verify", "example.com", "-f", bad, "--server", addr)
	if r.code != 1 || !strings.Contains(r.out, "mismatch") {
		t.Fatalf("wrong NS: %d\n%s", r.code, r.all())
	}
}

// Multi-string TXT was merged into one string on write ("a" "b" -> "ab").
func TestMultiStringTXTKeepsBoundaries(t *testing.T) {
	s := newAPI(t)
	f := writeTemp(t, "_http._tcp 300 IN TXT \"path=/\" \"u=admin\"\n")
	r := run(t, runOpts{env: apiEnv(s)}, "apply", "example.com", "-f", f, "--yes")
	if r.code != 0 {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	if got := s.RRSet("example.com", "_http._tcp", "TXT").Records[0].Value; got != `"path=/" "u=admin"` {
		t.Fatalf("created %s", got)
	}
	// A live value with the same data in one string is not a change, but
	// the difference is reported.
	s.AddRRSet("example.com", "_http._tcp", "TXT", hcloud.Ptr(300), `"path=/u=admin"`)
	r = run(t, runOpts{env: apiEnv(s)}, "plan", "example.com", "-f", f, "--detailed-exitcode")
	if r.code != 0 || !strings.Contains(r.out, "split into different character-strings") {
		t.Fatalf("plan: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: apiEnv(s)}, "records", "set", "example.com", "x", "TXT", "--value", `"a=1" "b=2"`)
	if got := s.RRSet("example.com", "x", "TXT").Records[0].Value; r.code != 0 || got != `"a=1" "b=2"` {
		t.Fatalf("records set: %d %s\n%s", r.code, got, r.all())
	}
}

// A CNAME created next to a live RRSet kept without --prune used to plan
// cleanly and fail at the create, after earlier steps ran.
func TestCNAMEConflictWithKeptLiveRRSetBlocks(t *testing.T) {
	s := newAPI(t)
	s.AddRRSet("example.com", "www", "A", hcloud.Ptr(300), "192.0.2.1")
	s.AddRRSet("example.com", "old", "TXT", hcloud.Ptr(300), `"bye"`)
	f := writeTemp(t, "www 300 IN CNAME example.com.\nother 300 IN A 192.0.2.5\n")
	e := apiEnv(s)
	r := run(t, runOpts{env: e}, "plan", "example.com", "-f", f)
	if r.code != 1 || !strings.Contains(r.out, "Blocker: www would have a CNAME next to A") || !strings.Contains(r.err, "--prune") {
		t.Fatalf("plan: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: agentEnv(s)}, "apply", "example.com", "-f", f, "--yes")
	if r.code != 1 || len(s.MutatingRequests()) != 0 {
		t.Fatalf("apply: %d %d\n%s", r.code, len(s.MutatingRequests()), r.all())
	}
	if b, _ := envelope(t, r.out)["data"].(map[string]any)["blockers"].([]any); len(b) != 1 {
		t.Fatalf("blockers = %v", r.out)
	}
	// With --prune the A RRSet is deleted first: no conflict.
	r = run(t, runOpts{env: e}, "apply", "example.com", "-f", f, "--prune", "--yes")
	if r.code != 0 || s.RRSet("example.com", "www", "A") != nil || s.RRSet("example.com", "www", "CNAME") == nil {
		t.Fatalf("apply --prune: %d\n%s", r.code, r.all())
	}
}

// Errors raised before PersistentPreRunE (cobra argument/flag parsing)
// printed plain text in agent mode.
func TestAgentModeUsageErrorsAreEnveloped(t *testing.T) {
	cases := []struct {
		env     map[string]string
		args    []string
		command string
	}{
		{nil, []string{"--agent", "zones", "get"}, "hdnsctl zones get"},
		{nil, []string{"--agent", "zonez", "list"}, "hdnsctl"},
		{nil, []string{"--agent", "zones", "list", "--bogus"}, "hdnsctl zones list"},
		{map[string]string{"HDNSCTL_AGENT_MODE": "1"}, []string{"zones", "get"}, "hdnsctl zones get"},
		{map[string]string{"HDNSCTL_AGENT_MODE": "1"}, []string{"-o", "xml", "version"}, "hdnsctl version"},
	}
	for _, c := range cases {
		r := run(t, runOpts{env: c.env}, c.args...)
		if r.code != 1 {
			t.Errorf("%v: exit %d", c.args, r.code)
			continue
		}
		env := envelope(t, r.out)
		if env["success"] != false || env["command"] != c.command || env["error"] == nil {
			t.Errorf("%v: envelope = %v", c.args, env)
		}
		if c.args[len(c.args)-1] != "version" && !strings.Contains(fmt.Sprint(env["hint"]), "--help") {
			t.Errorf("%v: hint = %v", c.args, env["hint"])
		}
	}
	// Humans still get plain text.
	r := run(t, runOpts{}, "zones", "get")
	if r.out != "" || !strings.Contains(r.err, "accepts 1 arg(s)") || !strings.Contains(r.err, "hdnsctl zones get --help") {
		t.Fatalf("human usage error: %q %q", r.out, r.err)
	}
}

// A panic in agent mode printed plain text and no envelope.
func TestPanicInAgentModeHasEnvelope(t *testing.T) {
	r := run(t, runOpts{env: map[string]string{"HDNSCTL_AGENT_MODE": "1"}, setup: func(a *App) {
		a.redactor.Add(tok)
		a.dnsHook = func(*dnsq.Client) { panic("boom with " + tok) }
	}}, "delegation", "example.com", "--resolver", "127.0.0.1:9")
	if r.code != 3 || strings.Contains(r.all(), tok) {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	env := envelope(t, r.out)
	if env["success"] != false || env["error"] != "internal error: boom with [REDACTED]" || env["command"] != "hdnsctl delegation" {
		t.Fatalf("envelope = %v", env)
	}
}

// auth login stored a relative --token-file verbatim, so every run from
// another directory failed (and auth status still exited 0).
func TestAuthLoginStoresAbsoluteTokenFile(t *testing.T) {
	s := newAPI(t)
	cfgDir := t.TempDir()
	work := t.TempDir()
	os.WriteFile(filepath.Join(work, "token"), []byte(tok+"\n"), 0o600)
	e := map[string]string{"HDNSCTL_CONFIG_DIR": cfgDir, "HCLOUD_ENDPOINT": s.Endpoint()}
	t.Chdir(work)
	r := run(t, runOpts{env: e}, "auth", "login", "--token-file", "token")
	if r.code != 0 {
		t.Fatalf("login: %d\n%s", r.code, r.all())
	}
	cfg, _ := os.ReadFile(filepath.Join(cfgDir, "config.yaml"))
	if !strings.Contains(string(cfg), "token_file: "+filepath.Join(work, "token")) {
		t.Fatalf("config = %s", cfg)
	}
	t.Chdir(t.TempDir())
	if r = run(t, runOpts{env: e}, "zones", "list"); r.code != 0 {
		t.Fatalf("zones list from another dir: %d\n%s", r.code, r.all())
	}
	os.Chmod(filepath.Join(work, "token"), 0o644)
	r = run(t, runOpts{env: e}, "auth", "status")
	if r.code != 1 || !strings.Contains(r.err, "too open") {
		t.Fatalf("status with a broken token file: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: map[string]string{"HDNSCTL_CONFIG_DIR": cfgDir, "HDNSCTL_AGENT_MODE": "1"}}, "auth", "status")
	if env := envelope(t, r.out); r.code != 1 || env["success"] != false || env["data"] == nil {
		t.Fatalf("agent status: %d\n%s", r.code, r.all())
	}
}

func TestAuthLoginHelpCreatesConfigDir(t *testing.T) {
	r := run(t, runOpts{}, "auth", "login", "--help")
	if !strings.Contains(r.out, "install -m 700 -d ~/.config/hdnsctl && install -m 600 /dev/null ~/.config/hdnsctl/token") {
		t.Fatalf("help example:\n%s", r.out)
	}
}

// The token was sent over plain http to any HCLOUD_ENDPOINT host.
func TestInsecureEndpointRefused(t *testing.T) {
	r := run(t, runOpts{env: map[string]string{"HCLOUD_TOKEN": tok, "HCLOUD_ENDPOINT": "http://192.0.2.1/v1"}}, "auth", "test")
	if r.code != 1 || !strings.Contains(r.err, "refusing to send the API token over plain http to 192.0.2.1") || strings.Contains(r.all(), tok) {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	for _, c := range []struct {
		url      string
		insecure bool
		ok       bool
	}{
		{"https://api.hetzner.cloud/v1", false, true},
		{"http://127.0.0.1:8080/v1", false, true},
		{"http://localhost/v1", false, true},
		{"http://[::1]:9/v1", false, true},
		{"http://api.example.com/v1", false, false},
		{"http://api.example.com/v1", true, true},
		{"ftp://api.example.com/v1", true, false},
		{"api.example.com", false, false},
	} {
		if err := checkEndpoint(c.url, c.insecure); (err == nil) != c.ok {
			t.Errorf("%s insecure=%v: %v", c.url, c.insecure, err)
		}
	}
	// A non-default endpoint is announced on stderr.
	s := newAPI(t)
	r = run(t, runOpts{env: apiEnv(s)}, "zones", "list")
	if r.code != 0 || !strings.Contains(r.err, "using API endpoint "+s.Endpoint()+" (from env HCLOUD_ENDPOINT)") {
		t.Fatalf("warning missing: %d\n%s", r.code, r.all())
	}
}

// The mock enforces maxItems 50 on record actions.
func TestMockRejectsMoreThan50Records(t *testing.T) {
	s := newAPI(t)
	s.AddRRSet("example.com", "a", "A", nil, "192.0.2.1")
	c := hcloud.New(tok, hcloud.WithEndpoint(s.Endpoint()))
	var recs []hcloud.Record
	for i := 1; i <= 51; i++ {
		recs = append(recs, hcloud.Record{Value: fmt.Sprintf("203.0.113.%d", i)})
	}
	if _, err := c.SetRRSetRecords(context.Background(), "example.com", "a", "A", recs); !hcloud.HasStatus(err, 422) {
		t.Fatalf("set_records with 51 records: %v", err)
	}
	if _, err := c.AddRRSetRecords(context.Background(), "example.com", "a", "A", nil, recs); !hcloud.HasStatus(err, 422) {
		t.Fatalf("add_records with 51 records: %v", err)
	}
}

// Cobra prints the help of a group and exits 0 for an unknown subcommand, so a
// typo in a script passed for success.
func TestUnknownSubcommandFails(t *testing.T) {
	for _, args := range [][]string{{"zones", "lisst"}, {"records", "sett", "example.com"}, {"auth", "nosuch"}, {"nosuch"}} {
		r := run(t, runOpts{}, args...)
		if r.code != 1 || r.out != "" || !strings.Contains(r.err, "unknown command") {
			t.Errorf("%v: exit %d, want 1 and an error on stderr only\n%s", args, r.code, r.all())
		}
	}

	r := run(t, runOpts{env: map[string]string{"HDNSCTL_AGENT_MODE": "1"}}, "zones", "lisst")
	env := envelope(t, r.out)
	if r.code != 1 || env["success"] != false || env["command"] != "hdnsctl zones" || !strings.Contains(env["error"].(string), "lisst") {
		t.Errorf("agent mode: exit %d\n%s", r.code, r.all())
	}

	for _, args := range [][]string{{"zones"}, {"zones", "--help"}, {"help", "zones"}} {
		if r := run(t, runOpts{}, args...); r.code != 0 || !strings.Contains(r.out, "Usage:") {
			t.Errorf("%v: exit %d, want 0 and the help\n%s", args, r.code, r.all())
		}
	}
}
