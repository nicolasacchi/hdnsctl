package plan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nicolasacchi/hdnsctl/internal/hcloud"
	"github.com/nicolasacchi/hdnsctl/internal/mockapi"
	"github.com/nicolasacchi/hdnsctl/internal/zonefile"
)

const token = "plan-test-token-abcdef"

func parseFixture(t *testing.T, name, zone string) *zonefile.Parsed {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	p, err := zonefile.ParseString(string(b), zone, zonefile.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func setup(t *testing.T, zone string) (*mockapi.Server, *hcloud.Client) {
	t.Helper()
	s := mockapi.New(token)
	t.Cleanup(s.Close)
	s.AddZone(zone, 3600)
	c := hcloud.New(token, hcloud.WithEndpoint(s.Endpoint()),
		hcloud.WithActionPolling(time.Millisecond, time.Millisecond, time.Second))
	return s, c
}

func live(t *testing.T, c *hcloud.Client, zone string) Live {
	t.Helper()
	z, err := c.GetZone(context.Background(), zone)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := c.ListRRSets(context.Background(), zone, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	return Live{ZoneTTL: uint32(z.TTL), RRSets: rs}
}

func TestImportGoogleExportIntoEmptyZone(t *testing.T) {
	for _, fx := range []struct{ file, zone string }{
		{"google-example-com.zone", "example.com"},
		{"google-example-org.zone", "example.org"},
	} {
		t.Run(fx.zone, func(t *testing.T) {
			s, c := setup(t, fx.zone)
			desired := parseFixture(t, fx.file, fx.zone)
			p, err := Compute(fx.zone, desired, live(t, c, fx.zone), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if p.Summary.Create != len(desired.RRSets) || p.Summary.Update != 0 || p.Summary.Delete != 0 || p.Summary.SkippedDeletes != 0 {
				t.Fatalf("summary = %+v, want %d creates only", p.Summary, len(desired.RRSets))
			}
			for _, ch := range p.Changes {
				if ch.Type == "SOA" || (ch.Type == "NS" && ch.Name == "@") {
					t.Fatalf("plan touches %s", ch.Key())
				}
			}
			if strings.Join(p.IgnoredLive, ",") != "@/NS,@/SOA" {
				t.Fatalf("ignored live = %v", p.IgnoredLive)
			}

			res, err := Apply(context.Background(), c, p, nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.Done != len(desired.RRSets) {
				t.Fatalf("done = %d", res.Done)
			}
			// Hetzner's own SOA/NS are untouched.
			if ns := s.RRSet(fx.zone, "@", "NS"); ns == nil || !strings.Contains(ns.Records[0].Value, "hetzner") {
				t.Fatalf("apex NS changed: %+v", ns)
			}
			// Re-planning the same file is a no-op.
			p2, err := Compute(fx.zone, desired, live(t, c, fx.zone), Options{Prune: true})
			if err != nil {
				t.Fatal(err)
			}
			if p2.HasChanges() || len(p2.Changes) != 0 {
				t.Fatalf("second plan not empty: %+v", p2.Changes)
			}
		})
	}
}

func TestVariantGivesEmptyPlan(t *testing.T) {
	_, c := setup(t, "example.com")
	desired := parseFixture(t, "google-example-com.zone", "example.com")
	p, err := Compute("example.com", desired, live(t, c, "example.com"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(context.Background(), c, p, nil); err != nil {
		t.Fatal(err)
	}
	variant := parseFixture(t, "example-com-variant.zone", "example.com")
	p2, err := Compute("example.com", variant, live(t, c, "example.com"), Options{Prune: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(p2.Changes) != 0 {
		for _, ch := range p2.Changes {
			t.Logf("%s %s add=%v remove=%v ttl %v->%v", ch.Kind, ch.Key(), ch.Add, ch.Remove, ptr(ch.OldTTL), ptr(ch.TTL))
		}
		t.Fatal("quoting/splitting/case/trailing-dot differences produced changes")
	}
	if p2.Summary.Unchanged != len(variant.RRSets) {
		t.Fatalf("unchanged = %d", p2.Summary.Unchanged)
	}
}

func ptr(p *uint32) any {
	if p == nil {
		return nil
	}
	return *p
}

func TestUpdatesDeletesAndTTL(t *testing.T) {
	s, c := setup(t, "example.com")
	s.AddRRSet("example.com", "www", "A", hcloud.Ptr(300), "192.0.2.1", "192.0.2.2")
	s.AddRRSet("example.com", "mail", "A", nil, "192.0.2.3")          // zone default 3600
	s.AddRRSet("example.com", "ftp", "A", nil, "192.0.2.4")           // zone default 3600, desired 300
	s.AddRRSet("example.com", "old", "TXT", hcloud.Ptr(300), `"bye"`) // absent from file
	s.AddRRSet("example.com", "@", "MX", hcloud.Ptr(300), "10 mx1.example.net.", "20 mx2.example.net.")

	file := `$TTL 300
www   IN A 192.0.2.2
www   IN A 192.0.2.9
mail  3600 IN A 192.0.2.3
ftp   IN A 192.0.2.4
@     IN MX 20 MX2.example.net.
@     IN MX 10 mx1.example.net.
new   IN AAAA 2001:db8::1
`
	desired, err := zonefile.ParseString(file, "example.com", zonefile.Options{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := Compute("example.com", desired, live(t, c, "example.com"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Change{}
	for _, ch := range p.Changes {
		got[ch.Key()] = ch
	}
	if ch := got["www/A"]; ch.Kind != Update || !ch.ValuesChanged || ch.TTLChanged ||
		strings.Join(ch.Add, ",") != "192.0.2.9" || strings.Join(ch.Remove, ",") != "192.0.2.1" {
		t.Errorf("www/A = %+v", ch)
	}
	if _, ok := got["mail/A"]; ok {
		t.Errorf("mail/A with ttl null and zone default 3600 must be unchanged: %+v", got["mail/A"])
	}
	if ch := got["ftp/A"]; ch.Kind != Update || ch.ValuesChanged || !ch.TTLChanged || *ch.OldTTL != 3600 || !ch.OldTTLDefault {
		t.Errorf("ftp/A = %+v", ch)
	}
	if _, ok := got["@/MX"]; ok {
		t.Errorf("MX order/case must not matter: %+v", got["@/MX"])
	}
	if ch := got["new/AAAA"]; ch.Kind != Create {
		t.Errorf("new/AAAA = %+v", ch)
	}
	if ch := got["old/TXT"]; ch.Kind != SkipDelete {
		t.Errorf("old/TXT without prune = %+v", ch)
	}
	if p.HasDeletes() || p.Summary.SkippedDeletes != 1 {
		t.Errorf("summary = %+v", p.Summary)
	}
	// Execution order: updates before creates, skip-deletes last.
	if p.Changes[0].Kind != Update || p.Changes[len(p.Changes)-1].Kind != SkipDelete {
		t.Errorf("order = %+v", p.Changes)
	}

	pruned, err := Compute("example.com", desired, live(t, c, "example.com"), Options{Prune: true})
	if err != nil {
		t.Fatal(err)
	}
	if pruned.Changes[0].Kind != Delete || pruned.Changes[0].Key() != "old/TXT" || !pruned.HasDeletes() {
		t.Fatalf("prune plan = %+v", pruned.Changes)
	}

	s.ResetRequests()
	res, err := Apply(context.Background(), c, pruned, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Done != 4 {
		t.Fatalf("done = %d (%+v)", res.Done, res.Steps)
	}
	var calls []string
	for _, r := range s.MutatingRequests() {
		calls = append(calls, r.Method+" "+strings.TrimPrefix(r.Path, "/v1/zones/example.com"))
	}
	want := []string{
		"DELETE /rrsets/old/TXT",
		"POST /rrsets/ftp/A/actions/change_ttl",
		"POST /rrsets/www/A/actions/set_records",
		"POST /rrsets",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
	if ftp := s.RRSet("example.com", "ftp", "A"); ftp.TTL == nil || *ftp.TTL != 300 {
		t.Fatalf("ftp ttl = %v", ftp.TTL)
	}
	again, _ := Compute("example.com", desired, live(t, c, "example.com"), Options{Prune: true})
	if again.HasChanges() {
		t.Fatalf("not converged: %+v", again.Changes)
	}
}

func TestManageApexNS(t *testing.T) {
	_, c := setup(t, "example.org")
	b, _ := os.ReadFile(filepath.Join("..", "..", "testdata", "google-example-org.zone"))
	desired, err := zonefile.ParseString(string(b), "example.org", zonefile.Options{KeepApexNS: true})
	if err != nil {
		t.Fatal(err)
	}
	p, err := Compute("example.org", desired, live(t, c, "example.org"), Options{ManageApexNS: true})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ch := range p.Changes {
		if ch.Key() == "@/NS" {
			found = ch.Kind == Update && ch.ValuesChanged
		}
		if ch.Type == "SOA" {
			t.Fatal("SOA must always be ignored")
		}
	}
	if !found {
		t.Fatalf("apex NS update expected with ManageApexNS: %+v", p.Changes)
	}
}

func TestApplyStopsOnFailure(t *testing.T) {
	s, c := setup(t, "example.com")
	s.AddRRSet("example.com", "a", "A", hcloud.Ptr(300), "192.0.2.1")
	s.SetRRSetProtection("example.com", "a", "A", true)
	desired, _ := zonefile.ParseString("a 300 IN A 192.0.2.2\nb 300 IN A 192.0.2.3\n", "example.com", zonefile.Options{})
	p, err := Compute("example.com", desired, live(t, c, "example.com"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Warnings) == 0 {
		t.Error("expected a protection warning")
	}
	res, err := Apply(context.Background(), c, p, nil)
	if err == nil || !hcloud.HasStatus(err, 423) {
		t.Fatalf("err = %v", err)
	}
	if res.Fail != 1 || res.Steps[1].Status != "not-run" {
		t.Fatalf("steps = %+v", res.Steps)
	}
	if s.RRSet("example.com", "b", "A") != nil {
		t.Fatal("create ran after a failure")
	}
}

func TestApplyReportsActionError(t *testing.T) {
	s, c := setup(t, "example.com")
	s.ActionMode = mockapi.ActionsFail
	s.PollsToFinish = 1
	desired, _ := zonefile.ParseString("b 300 IN A 192.0.2.3\n", "example.com", zonefile.Options{})
	p, _ := Compute("example.com", desired, live(t, c, "example.com"), Options{})
	res, err := Apply(context.Background(), c, p, nil)
	if err == nil || !strings.Contains(err.Error(), "action_failed") {
		t.Fatalf("err = %v", err)
	}
	if res.Steps[0].Status != "failed" || len(res.Steps[0].Actions) != 1 {
		t.Fatalf("step = %+v", res.Steps[0])
	}
}
