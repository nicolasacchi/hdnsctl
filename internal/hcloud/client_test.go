package hcloud_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nicolasacchi/hdnsctl/internal/hcloud"
	"github.com/nicolasacchi/hdnsctl/internal/mockapi"
)

const testToken = "test-token-0123456789abcdef"

func noSleep(ctx context.Context, d time.Duration) error { return ctx.Err() }

func newClient(t *testing.T, s *mockapi.Server, opts ...hcloud.Option) *hcloud.Client {
	t.Helper()
	base := []hcloud.Option{
		hcloud.WithEndpoint(s.Endpoint()),
		hcloud.WithSleep(noSleep),
		hcloud.WithActionPolling(time.Millisecond, time.Millisecond, time.Second),
	}
	return hcloud.New(testToken, append(base, opts...)...)
}

func TestListZonesPagination(t *testing.T) {
	s := mockapi.New(testToken)
	defer s.Close()
	for i := 0; i < 120; i++ {
		s.AddZone(fmt.Sprintf("zone%03d.example", i), 0)
	}
	c := newClient(t, s)
	zones, err := c.ListZones(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(zones) != 120 {
		t.Fatalf("got %d zones, want 120", len(zones))
	}
	var pages []string
	for _, r := range s.Requests() {
		if r.Query.Get("per_page") != "50" {
			t.Errorf("per_page = %q, want 50 (spec max)", r.Query.Get("per_page"))
		}
		pages = append(pages, r.Query.Get("page"))
	}
	if strings.Join(pages, ",") != "1,2,3" {
		t.Fatalf("pages requested = %v, want 1,2,3", pages)
	}
}

func TestListRRSetsPaginationAndFilters(t *testing.T) {
	s := mockapi.New(testToken)
	defer s.Close()
	s.AddZone("example.com", 0)
	for i := 0; i < 60; i++ {
		s.AddRRSet("example.com", fmt.Sprintf("h%02d", i), "A", nil, "192.0.2.1")
	}
	c := newClient(t, s)
	all, err := c.ListRRSets(context.Background(), "example.com", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 62 { // 60 + SOA + NS
		t.Fatalf("got %d rrsets, want 62", len(all))
	}
	s.ResetRequests()
	only, err := c.ListRRSets(context.Background(), "example.com", "h01", []string{"A", "AAAA"})
	if err != nil {
		t.Fatal(err)
	}
	if len(only) != 1 || only[0].Name != "h01" {
		t.Fatalf("filtered list = %+v", only)
	}
	q := s.Requests()[0].Query
	if q.Get("name") != "h01" || strings.Join(q["type"], ",") != "A,AAAA" {
		t.Fatalf("query = %v", q)
	}
}

func TestRRSetLifecycle(t *testing.T) {
	s := mockapi.New(testToken)
	defer s.Close()
	s.AddZone("example.com", 0)
	c := newClient(t, s)
	ctx := context.Background()

	rs, act, err := c.CreateRRSet(ctx, "example.com", hcloud.RRSetCreateOpts{
		Name: "www", Type: "A", TTL: hcloud.Ptr(300),
		Records: []hcloud.Record{{Value: "192.0.2.10"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rs.ID != "www/A" || act == nil {
		t.Fatalf("create returned %+v %+v", rs, act)
	}
	if _, err := c.WaitForAction(ctx, act); err != nil {
		t.Fatal(err)
	}

	steps := []struct {
		name string
		fn   func() (*hcloud.Action, error)
		path string
		body string
	}{
		{"add", func() (*hcloud.Action, error) {
			return c.AddRRSetRecords(ctx, "example.com", "www", "A", nil, []hcloud.Record{{Value: "192.0.2.11"}})
		}, "/v1/zones/example.com/rrsets/www/A/actions/add_records", `{"records":[{"value":"192.0.2.11"}]}`},
		{"set", func() (*hcloud.Action, error) {
			return c.SetRRSetRecords(ctx, "example.com", "www", "A", []hcloud.Record{{Value: "192.0.2.20"}, {Value: "192.0.2.21"}})
		}, "/v1/zones/example.com/rrsets/www/A/actions/set_records", `{"records":[{"value":"192.0.2.20"},{"value":"192.0.2.21"}]}`},
		{"remove", func() (*hcloud.Action, error) {
			return c.RemoveRRSetRecords(ctx, "example.com", "www", "A", []hcloud.Record{{Value: "192.0.2.21"}})
		}, "/v1/zones/example.com/rrsets/www/A/actions/remove_records", `{"records":[{"value":"192.0.2.21"}]}`},
		{"ttl", func() (*hcloud.Action, error) {
			return c.ChangeRRSetTTL(ctx, "example.com", "www", "A", hcloud.Ptr(600))
		}, "/v1/zones/example.com/rrsets/www/A/actions/change_ttl", `{"ttl":600}`},
		{"ttl-default", func() (*hcloud.Action, error) {
			return c.ChangeRRSetTTL(ctx, "example.com", "www", "A", nil)
		}, "/v1/zones/example.com/rrsets/www/A/actions/change_ttl", `{"ttl":null}`},
		{"delete", func() (*hcloud.Action, error) {
			return c.DeleteRRSet(ctx, "example.com", "www", "A")
		}, "/v1/zones/example.com/rrsets/www/A", ``},
	}
	for _, st := range steps {
		s.ResetRequests()
		a, err := st.fn()
		if err != nil {
			t.Fatalf("%s: %v", st.name, err)
		}
		if a == nil || a.Status != hcloud.ActionSuccess {
			t.Fatalf("%s: action = %+v", st.name, a)
		}
		req := s.Requests()[0]
		if req.Path != st.path {
			t.Errorf("%s: path = %s, want %s", st.name, req.Path, st.path)
		}
		if strings.TrimSpace(string(req.Body)) != st.body {
			t.Errorf("%s: body = %s, want %s", st.name, req.Body, st.body)
		}
		switch st.name {
		case "set":
			got := s.RRSet("example.com", "www", "A")
			if len(got.Records) != 2 {
				t.Errorf("after set: %+v", got.Records)
			}
		case "ttl":
			if got := s.RRSet("example.com", "www", "A"); got.TTL == nil || *got.TTL != 600 {
				t.Errorf("after change_ttl: %+v", got.TTL)
			}
		case "ttl-default":
			if got := s.RRSet("example.com", "www", "A"); got.TTL != nil {
				t.Errorf("after change_ttl null: %+v", *got.TTL)
			}
		case "delete":
			if s.RRSet("example.com", "www", "A") != nil {
				t.Error("rrset still present after delete")
			}
		}
	}
}

func TestChangeTTLBodyAlwaysHasTTLKey(t *testing.T) {
	s := mockapi.New(testToken)
	defer s.Close()
	s.AddZone("example.com", 0)
	s.AddRRSet("example.com", "www", "A", nil, "192.0.2.1")
	c := newClient(t, s)
	if _, err := c.ChangeRRSetTTL(context.Background(), "example.com", "www", "A", hcloud.Ptr(300)); err != nil {
		t.Fatal(err)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(s.Requests()[0].Body, &body); err != nil {
		t.Fatal(err)
	}
	if string(body["ttl"]) != "300" {
		t.Fatalf("change_ttl body = %s", s.Requests()[0].Body)
	}
}

func TestWaitForActionPolling(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		wantErr any
	}{
		{mockapi.ActionsRun, nil},
		{mockapi.ActionsFail, &hcloud.ActionFailedError{}},
		{mockapi.ActionsStuck, &hcloud.ActionTimeoutError{}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			s := mockapi.New(testToken)
			defer s.Close()
			s.ActionMode = tc.mode
			s.PollsToFinish = 3
			s.AddZone("example.com", 0)
			c := hcloud.New(testToken, hcloud.WithEndpoint(s.Endpoint()),
				hcloud.WithActionPolling(time.Millisecond, 2*time.Millisecond, 200*time.Millisecond))
			_, act, err := c.CreateRRSet(context.Background(), "example.com", hcloud.RRSetCreateOpts{
				Name: "www", Type: "A", Records: []hcloud.Record{{Value: "192.0.2.1"}}})
			if err != nil {
				t.Fatal(err)
			}
			if act.Status != hcloud.ActionRunning {
				t.Fatalf("initial status %s", act.Status)
			}
			final, err := c.WaitForAction(context.Background(), act)
			polls := 0
			for _, r := range s.Requests() {
				if strings.HasPrefix(r.Path, "/v1/zones/actions/") {
					polls++
				}
			}
			switch want := tc.wantErr.(type) {
			case nil:
				if err != nil || final.Status != hcloud.ActionSuccess {
					t.Fatalf("err=%v final=%+v", err, final)
				}
				if polls != 3 {
					t.Fatalf("polls = %d, want 3", polls)
				}
			case *hcloud.ActionFailedError:
				if !errors.As(err, &want) || want.Code != "action_failed" {
					t.Fatalf("err = %v", err)
				}
			case *hcloud.ActionTimeoutError:
				if !errors.As(err, &want) {
					t.Fatalf("err = %v", err)
				}
				if polls < 2 {
					t.Fatalf("polls = %d, expected several", polls)
				}
			}
		})
	}
}

func TestErrorHandling(t *testing.T) {
	s := mockapi.New(testToken)
	defer s.Close()
	s.AddZone("example.com", 0)
	ctx := context.Background()

	// 401 with the spec error shape.
	bad := hcloud.New("wrong-token-value", hcloud.WithEndpoint(s.Endpoint()))
	_, err := bad.GetZone(ctx, "example.com")
	var ae *hcloud.APIError
	if !errors.As(err, &ae) || ae.StatusCode != 401 || ae.Code != "unauthorized" || ae.Message != "unable to authenticate" {
		t.Fatalf("401: %v", err)
	}
	if ae.Hint() == "" {
		t.Error("401 should carry a hint")
	}
	if strings.Contains(err.Error(), "wrong-token-value") {
		t.Fatal("error leaks token")
	}

	c := newClient(t, s)
	// 404
	_, err = c.GetRRSet(ctx, "example.com", "nope", "A")
	if !hcloud.IsNotFound(err) {
		t.Fatalf("404: %v", err)
	}
	// 422 invalid_input with details.fields
	_, _, err = c.CreateRRSet(ctx, "example.com", hcloud.RRSetCreateOpts{Name: "www", Type: "A"})
	if !errors.As(err, &ae) || ae.StatusCode != 422 || ae.Code != "invalid_input" {
		t.Fatalf("422: %v", err)
	}
	if !strings.Contains(err.Error(), "records: must not be empty") {
		t.Fatalf("422 details not rendered: %v", err)
	}
}

func TestRateLimitRetriesGETOnly(t *testing.T) {
	s := mockapi.New(testToken)
	defer s.Close()
	s.AddZone("example.com", 0)
	now := time.Unix(1_800_000_000, 0)
	var limited atomic.Int32
	s.Hook = func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		if limited.Load() > 0 {
			limited.Add(-1)
			w.Header().Set("RateLimit-Limit", "3600")
			w.Header().Set("RateLimit-Remaining", "0")
			w.Header().Set("RateLimit-Reset", strconv.FormatInt(now.Add(5*time.Second).Unix(), 10))
			mockapi.WriteError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "limit reached", nil)
			return true
		}
		return false
	}
	var waits []time.Duration
	c := hcloud.New(testToken, hcloud.WithEndpoint(s.Endpoint()),
		hcloud.WithClock(func() time.Time { return now }),
		hcloud.WithRetry(3, 30*time.Second),
		hcloud.WithSleep(func(ctx context.Context, d time.Duration) error { waits = append(waits, d); return nil }))

	limited.Store(2)
	if _, err := c.GetZone(context.Background(), "example.com"); err != nil {
		t.Fatalf("GET should succeed after retries: %v", err)
	}
	if len(waits) != 2 || waits[0] != 5*time.Second {
		t.Fatalf("waits = %v, want two waits of 5s (RateLimit-Reset)", waits)
	}

	// Bounded: a reset far in the future is capped.
	waits = nil
	limited.Store(1)
	s.Hook = func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		if limited.Load() > 0 {
			limited.Add(-1)
			w.Header().Set("RateLimit-Reset", strconv.FormatInt(now.Add(time.Hour).Unix(), 10))
			mockapi.WriteError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "limit reached", nil)
			return true
		}
		return false
	}
	if _, err := c.GetZone(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 1 || waits[0] != 30*time.Second {
		t.Fatalf("waits = %v, want one capped wait of 30s", waits)
	}

	// POST is not retried.
	waits = nil
	limited.Store(1)
	s.ResetRequests()
	_, err := c.AddRRSetRecords(context.Background(), "example.com", "www", "A", nil, []hcloud.Record{{Value: "192.0.2.1"}})
	var ae *hcloud.APIError
	if !errors.As(err, &ae) || ae.StatusCode != 429 {
		t.Fatalf("POST 429: %v", err)
	}
	if ae.RateLimitReset.IsZero() || !strings.Contains(ae.Hint(), "rate limit") {
		t.Fatalf("429 error lacks reset info: %+v", ae)
	}
	if len(s.Requests()) != 1 || len(waits) != 0 {
		t.Fatalf("POST was retried: %d requests, waits %v", len(s.Requests()), waits)
	}
}

func TestReadOnlyRefusesMutations(t *testing.T) {
	s := mockapi.New(testToken)
	defer s.Close()
	s.AddZone("example.com", 0)
	c := newClient(t, s, hcloud.WithReadOnly(true))
	ctx := context.Background()
	if _, err := c.GetZone(ctx, "example.com"); err != nil {
		t.Fatal(err)
	}
	_, err := c.DeleteZone(ctx, "example.com")
	var ro *hcloud.ReadOnlyError
	if !errors.As(err, &ro) {
		t.Fatalf("delete on read-only client: %v", err)
	}
	if n := len(s.MutatingRequests()); n != 0 {
		t.Fatalf("%d mutating requests reached the server", n)
	}
}

func TestDebugDumpRedactsToken(t *testing.T) {
	s := mockapi.New(testToken)
	defer s.Close()
	s.AddZone("example.com", 0)
	var buf bytes.Buffer
	c := newClient(t, s, hcloud.WithDebug(&buf))
	if _, err := c.GetZone(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, testToken) {
		t.Fatalf("debug output leaks token:\n%s", out)
	}
	if !strings.Contains(out, "Authorization: [REDACTED]") || !strings.Contains(out, "> GET ") {
		t.Fatalf("debug output missing expected lines:\n%s", out)
	}
}

func TestZoneOperations(t *testing.T) {
	s := mockapi.New(testToken)
	defer s.Close()
	c := newClient(t, s)
	ctx := context.Background()
	z, act, err := c.CreateZone(ctx, hcloud.CreateZoneOpts{Name: "example.org", TTL: hcloud.Ptr(600),
		RRSets: []hcloud.RRSetCreateOpts{{Name: "www", Type: "A", Records: []hcloud.Record{{Value: "192.0.2.5"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if z.Name != "example.org" || z.TTL != 600 || act == nil || len(z.AuthoritativeNameservers.Assigned) != 3 {
		t.Fatalf("create zone = %+v", z)
	}
	var body map[string]any
	json.Unmarshal(s.Requests()[0].Body, &body)
	if body["mode"] != "primary" {
		t.Fatalf("mode not defaulted to primary: %v", body)
	}
	zf, err := c.ExportZonefile(ctx, "example.org")
	if err != nil || !strings.Contains(zf, "$ORIGIN") || !strings.Contains(zf, "192.0.2.5") {
		t.Fatalf("export: %q %v", zf, err)
	}
	if _, err := c.ChangeZoneProtection(ctx, "example.org", true); err != nil {
		t.Fatal(err)
	}
	_, err = c.DeleteZone(ctx, "example.org")
	if !hcloud.HasStatus(err, 423) {
		t.Fatalf("delete protected zone: %v", err)
	}
	if _, err := c.ChangeZoneProtection(ctx, "example.org", false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DeleteZone(ctx, "example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetZone(ctx, "example.org"); !hcloud.IsNotFound(err) {
		t.Fatalf("zone still present: %v", err)
	}
}
