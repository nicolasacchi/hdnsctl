package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/nicolasacchi/hdnsctl/internal/dnsq"
	"github.com/nicolasacchi/hdnsctl/internal/dnstest"
	"github.com/nicolasacchi/hdnsctl/internal/hcloud"
	"github.com/nicolasacchi/hdnsctl/internal/mockapi"
)

const tok = "hdns-secret-TOKEN-0123456789abcdef"

type result struct {
	out, err string
	code     int
}

func (r result) all() string { return r.out + r.err }

type runOpts struct {
	env         map[string]string
	stdin       string
	interactive bool
	setup       func(*App)
}

// run executes hdnsctl in-process with a fully controlled environment (the
// real one, e.g. CLAUDECODE=1, never leaks in).
func run(t *testing.T, o runOpts, args ...string) result {
	t.Helper()
	env := map[string]string{}
	for k, v := range o.env {
		env[k] = v
	}
	if _, ok := env["HDNSCTL_CONFIG_DIR"]; !ok {
		env["HDNSCTL_CONFIG_DIR"] = t.TempDir()
	}
	var out, errb bytes.Buffer
	root, app := NewRootCmd("test", "none", "unknown", IO{
		In: strings.NewReader(o.stdin), Out: &out, Err: &errb,
		Getenv:      func(k string) string { return env[k] },
		Interactive: func() bool { return o.interactive },
	})
	if o.setup != nil {
		o.setup(app)
	}
	code := Run(root, app, args)
	return result{out.String(), errb.String(), code}
}

func apiEnv(s *mockapi.Server) map[string]string {
	return map[string]string{"HCLOUD_TOKEN": tok, "HCLOUD_ENDPOINT": s.Endpoint()}
}

func agentEnv(s *mockapi.Server) map[string]string {
	e := apiEnv(s)
	e["HDNSCTL_AGENT_MODE"] = "1"
	return e
}

func fx(name string) string { return filepath.Join("..", "testdata", name) }

func envelope(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(s)), &m); err != nil {
		t.Fatalf("not a JSON envelope: %v\n%s", err, s)
	}
	return m
}

func newAPI(t *testing.T) *mockapi.Server {
	s := mockapi.New(tok)
	t.Cleanup(s.Close)
	s.AddZone("example.com", 3600)
	return s
}

func TestPlanAndDryRunSendNoMutatingRequests(t *testing.T) {
	s := newAPI(t)
	s.AddRRSet("example.com", "old", "TXT", hcloud.Ptr(300), `"bye"`)
	s.AddRRSet("example.com", "web", "A", hcloud.Ptr(300), "192.0.2.1")
	s.Hook = func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.Method != http.MethodGet {
			t.Errorf("mutating request reached the API: %s %s", r.Method, r.URL.Path)
			mockapi.WriteError(w, 500, "server_error", "test forbids mutations", nil)
			return true
		}
		return false
	}
	e := apiEnv(s)
	cases := [][]string{
		{"plan", "example.com", "-f", fx("google-example-com.zone")},
		{"plan", "example.com", "-f", fx("google-example-com.zone"), "--prune", "--manage-apex-ns"},
		{"apply", "example.com", "-f", fx("google-example-com.zone"), "--prune", "--dry-run", "--yes"},
		{"apply", "example.com", "-f", fx("google-example-com.zone"), "--dry-run"},
		{"zones", "create", "example.org", "--from-file", fx("google-example-org.zone"), "--dry-run"},
		{"zones", "import", "example.com", fx("google-example-com.zone"), "--dry-run", "--yes"},
		{"zones", "delete", "example.com", "--dry-run", "--yes"},
		{"zones", "protect", "example.com", "--dry-run"},
		{"records", "set", "example.com", "web", "A", "--value", "192.0.2.2", "--ttl", "600", "--dry-run"},
		{"--agent", "records", "set", "example.com", "web", "A", "--value", "192.0.2.2", "--dry-run"},
		{"records", "set", "example.com", "new", "A", "--value", "192.0.2.3", "--dry-run"},
		{"records", "add", "example.com", "web", "A", "--value", "192.0.2.4", "--dry-run"},
		{"records", "remove", "example.com", "web", "A", "--value", "192.0.2.1", "--dry-run", "--yes"},
		{"records", "delete", "example.com", "old", "TXT", "--dry-run", "--yes"},
	}
	for _, args := range cases {
		r := run(t, runOpts{env: e}, args...)
		if r.code != 0 {
			t.Errorf("%v: exit %d\n%s", args, r.code, r.all())
		}
	}
	if n := len(s.MutatingRequests()); n != 0 {
		t.Fatalf("%d mutating requests were sent", n)
	}
	r := run(t, runOpts{env: e}, "apply", "example.com", "-f", fx("google-example-com.zone"), "--prune", "--dry-run", "--yes")
	if !strings.Contains(r.out, "+ create www/CNAME") || !strings.Contains(r.out, "- delete old/TXT") || !strings.Contains(r.out, "Dry run") {
		t.Fatalf("dry-run output:\n%s", r.out)
	}
	// records set --dry-run shows the values it would remove.
	r = run(t, runOpts{env: agentEnv(s)}, "records", "set", "example.com", "web", "A", "--value", "192.0.2.2", "--dry-run")
	data := envelope(t, r.out)["data"].(map[string]any)
	if rm, _ := data["removed"].([]any); len(rm) != 1 || rm[0] != "192.0.2.1" {
		t.Fatalf("dry-run removed = %v", data)
	}
}

func TestApplyEndToEnd(t *testing.T) {
	s := newAPI(t)
	e := apiEnv(s)
	r := run(t, runOpts{env: e}, "apply", "example.com", "-f", fx("google-example-com.zone"), "--yes")
	if r.code != 0 {
		t.Fatalf("apply: %d\n%s", r.code, r.all())
	}
	if !strings.Contains(r.out, "21 change(s) applied, 0 failed") {
		t.Fatalf("apply output:\n%s", r.out)
	}
	if ns := s.RRSet("example.com", "@", "NS"); !strings.Contains(ns.Records[0].Value, "hetzner") {
		t.Fatal("apex NS replaced")
	}
	for _, f := range []string{"google-example-com.zone", "example-com-variant.zone"} {
		r = run(t, runOpts{env: e}, "plan", "example.com", "-f", fx(f), "--prune", "--detailed-exitcode")
		if r.code != 0 || !strings.Contains(r.out, "No changes") {
			t.Fatalf("plan %s after apply: %d\n%s", f, r.code, r.all())
		}
	}
	r = run(t, runOpts{env: e}, "plan", "example.com", "-f", fx("google-example-org.zone"), "--detailed-exitcode")
	if r.code != 1 { // out-of-zone records
		t.Fatalf("wrong-zone file: %d\n%s", r.code, r.all())
	}
	s.AddRRSet("example.com", "extra", "A", nil, "192.0.2.50")
	r = run(t, runOpts{env: e}, "plan", "example.com", "-f", fx("google-example-com.zone"), "--detailed-exitcode")
	if r.code != 0 || !strings.Contains(r.out, "! keep   extra/A") {
		t.Fatalf("skip-delete without prune: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: e}, "plan", "example.com", "-f", fx("google-example-com.zone"), "--prune", "--detailed-exitcode")
	if r.code != 2 {
		t.Fatalf("--detailed-exitcode with changes: %d", r.code)
	}
}

func TestPlanEmptyNeedsNoToken(t *testing.T) {
	r := run(t, runOpts{}, "plan", "example.org", "-f", fx("google-example-org.zone"), "--empty")
	if r.code != 0 || !strings.Contains(r.out, "+ create @/MX ttl 300") || !strings.Contains(r.out, "0 .") {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	if !strings.Contains(r.out, "@/SOA (1 record(s)): SOA is managed by Hetzner") || !strings.Contains(r.out, "@/NS (4 record(s))") {
		t.Fatalf("ignored SOA/NS not reported:\n%s", r.out)
	}
}

func TestAgentModeRefusesDestructiveWithoutYes(t *testing.T) {
	s := newAPI(t)
	s.AddRRSet("example.com", "old", "TXT", hcloud.Ptr(300), `"bye"`)
	e := agentEnv(s)
	refused := [][]string{
		{"records", "delete", "example.com", "old", "TXT"},
		{"records", "remove", "example.com", "old", "TXT", "--value", "bye"},
		{"records", "set", "example.com", "old", "TXT", "--value", "hello"},
		{"zones", "delete", "example.com"},
		{"zones", "import", "example.com", fx("google-example-com.zone")},
		{"apply", "example.com", "-f", fx("google-example-com.zone"), "--prune"},
	}
	for _, args := range refused {
		r := run(t, runOpts{env: e, interactive: true, stdin: "y\n"}, args...)
		if r.code != 1 {
			t.Errorf("%v: exit %d, want 1\n%s", args, r.code, r.all())
			continue
		}
		env := envelope(t, r.out)
		if env["success"] != false || !strings.Contains(env["error"].(string), "without --yes") || !strings.Contains(env["hint"].(string), "only after they approve") {
			t.Errorf("%v: envelope = %v", args, env)
		}
	}
	if n := len(s.MutatingRequests()); n != 0 {
		t.Fatalf("%d mutating requests despite refusal", n)
	}

	// Purely additive apply proceeds in agent mode without --yes.
	r := run(t, runOpts{env: e}, "apply", "example.com", "-f", fx("google-example-org.zone"), "--skip-unsupported")
	if r.code != 1 { // wrong zone: sanity check that errors are enveloped
		t.Fatalf("expected out-of-zone error, got %d", r.code)
	}
	r = run(t, runOpts{env: e}, "records", "add", "example.com", "new", "A", "--value", "192.0.2.5")
	if r.code != 0 || envelope(t, r.out)["success"] != true {
		t.Fatalf("records add: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: e}, "records", "delete", "example.com", "old", "TXT", "--yes")
	if r.code != 0 || s.RRSet("example.com", "old", "TXT") != nil {
		t.Fatalf("delete with --yes: %d\n%s", r.code, r.all())
	}
}

func TestAgentApplyAdditiveProceeds(t *testing.T) {
	s := newAPI(t)
	r := run(t, runOpts{env: agentEnv(s)}, "apply", "example.com", "-f", fx("google-example-com.zone"))
	if r.code != 0 {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	env := envelope(t, r.out)
	if env["success"] != true || env["command"] != "hdnsctl apply" {
		t.Fatalf("envelope = %v", env)
	}
	// Now a value change that removes records needs --yes.
	f := filepath.Join(t.TempDir(), "z.zone")
	os.WriteFile(f, []byte("w2 300 IN A 192.0.2.77\n"), 0o600)
	before := len(s.MutatingRequests())
	r = run(t, runOpts{env: agentEnv(s)}, "apply", "example.com", "-f", f)
	if r.code != 0 { // new w2/A is a create; the other RRSets are kept (skip-delete)
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	s.AddRRSet("example.com", "multi", "A", nil, "192.0.2.10", "192.0.2.11")
	os.WriteFile(f, []byte("multi 3600 IN A 192.0.2.10\n"), 0o600)
	mid := len(s.MutatingRequests())
	r = run(t, runOpts{env: agentEnv(s)}, "apply", "example.com", "-f", f)
	if r.code != 1 || !strings.Contains(r.out, "without --yes") {
		t.Fatalf("removing a value must need --yes: %d\n%s", r.code, r.all())
	}
	if len(s.MutatingRequests()) != mid || mid <= before {
		t.Fatalf("mutations: before=%d mid=%d now=%d", before, mid, len(s.MutatingRequests()))
	}
}

func TestInteractiveConfirmation(t *testing.T) {
	s := newAPI(t)
	s.AddRRSet("example.com", "a", "A", nil, "192.0.2.1")
	e := apiEnv(s)
	r := run(t, runOpts{env: e}, "records", "delete", "example.com", "a", "A")
	if r.code != 1 || !strings.Contains(r.err, "no interactive terminal") {
		t.Fatalf("non-interactive: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: e, interactive: true, stdin: "n\n"}, "records", "delete", "example.com", "a", "A")
	if r.code != 1 || !strings.Contains(r.err, "Aborted") || s.RRSet("example.com", "a", "A") == nil {
		t.Fatalf("answer n: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: e, interactive: true, stdin: "y\n"}, "records", "delete", "example.com", "a", "A")
	if r.code != 0 || s.RRSet("example.com", "a", "A") != nil {
		t.Fatalf("answer y: %d\n%s", r.code, r.all())
	}
	// apply in a terminal shows the plan and asks even for creates.
	r = run(t, runOpts{env: e, interactive: true, stdin: "n\n"}, "apply", "example.com", "-f", fx("google-example-com.zone"))
	if r.code != 1 || !strings.Contains(r.err, "+ create www/CNAME") || !strings.Contains(r.err, "[y/N]") {
		t.Fatalf("interactive apply: %d\n%s", r.code, r.all())
	}
	if n := len(s.MutatingRequests()); n != 1 {
		t.Fatalf("mutations = %d, want only the confirmed delete", n)
	}
}

func TestTokenNeverPrinted(t *testing.T) {
	s := newAPI(t)
	e := apiEnv(s)
	checks := []result{
		run(t, runOpts{env: e}, "--debug", "zones", "list"),
		run(t, runOpts{env: e}, "--debug", "-o", "json", "records", "list", "example.com"),
		run(t, runOpts{env: e}, "auth", "status"),
		run(t, runOpts{env: e}, "auth", "status", "-o", "json"),
		run(t, runOpts{env: e}, "auth", "test"),
		run(t, runOpts{env: agentEnv(s)}, "--debug", "zones", "get", "nope.example"),
	}
	debug := checks[0]
	if !strings.Contains(debug.err, "Authorization: [REDACTED]") {
		t.Fatalf("debug trace missing:\n%s", debug.err)
	}
	// Wrong token: 401 path.
	s2 := mockapi.New("another-valid-token-xyz")
	defer s2.Close()
	checks = append(checks, run(t, runOpts{env: map[string]string{"HCLOUD_TOKEN": tok, "HCLOUD_ENDPOINT": s2.Endpoint()}}, "--debug", "zones", "list"))
	if last := checks[len(checks)-1]; last.code != 1 || !strings.Contains(last.err, "401") || !strings.Contains(last.err, "auth status") {
		t.Fatalf("401 handling: %d\n%s", last.code, last.all())
	}
	// Inline config token.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("token: "+tok+"\nendpoint: "+s.Endpoint()+"\n"), 0o600)
	cfgEnv := map[string]string{"HDNSCTL_CONFIG_DIR": dir}
	checks = append(checks,
		run(t, runOpts{env: cfgEnv}, "auth", "status", "-o", "yaml"),
		run(t, runOpts{env: cfgEnv}, "--debug", "--verbose", "zones", "list"),
	)
	for i, r := range checks {
		if strings.Contains(r.all(), tok) {
			t.Errorf("check %d leaks the token:\n%s", i, r.all())
		}
	}
	if !strings.Contains(checks[len(checks)-2].out, "config token") {
		t.Errorf("status lacks source:\n%s", checks[len(checks)-2].out)
	}
}

func TestPanicIsRedacted(t *testing.T) {
	s := newAPI(t)
	r := run(t, runOpts{env: apiEnv(s), setup: func(a *App) {
		a.redactor.Add(tok)
		a.dnsHook = func(*dnsq.Client) { panic("boom with " + tok) }
	}}, "delegation", "example.com", "--resolver", "127.0.0.1:9")
	if r.code != 3 || strings.Contains(r.all(), tok) || !strings.Contains(r.err, "internal error: boom with [REDACTED]") {
		t.Fatalf("panic output: %d\n%s", r.code, r.all())
	}
}

func TestAuthLoginStatusLogout(t *testing.T) {
	s := newAPI(t)
	cfgDir := t.TempDir()
	tf := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tf, []byte(tok+"\n"), 0o600)
	e := map[string]string{"HDNSCTL_CONFIG_DIR": cfgDir, "HCLOUD_ENDPOINT": s.Endpoint()}

	r := run(t, runOpts{env: e}, "auth", "login", "--token-file", tf)
	if r.code != 0 {
		t.Fatalf("login: %d\n%s", r.code, r.all())
	}
	cfg, _ := os.ReadFile(filepath.Join(cfgDir, "config.yaml"))
	if !strings.Contains(string(cfg), "token_file: "+tf) || strings.Contains(string(cfg), tok) {
		t.Fatalf("config = %s", cfg)
	}
	fi, _ := os.Stat(filepath.Join(cfgDir, "config.yaml"))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %o", fi.Mode().Perm())
	}
	if len(s.Requests()) != 1 || s.Requests()[0].Query.Get("per_page") != "1" {
		t.Fatalf("login must validate with GET /zones?per_page=1: %+v", s.Requests())
	}
	r = run(t, runOpts{env: e}, "auth", "status", "-o", "json")
	var st map[string]any
	json.Unmarshal([]byte(r.out), &st)
	if st["kind"] != "config token_file" || st["path"] != tf || st["token_file_ok"] != true {
		t.Fatalf("status = %s", r.out)
	}
	r = run(t, runOpts{env: e}, "auth", "test", "-o", "json")
	if r.code != 0 || !strings.Contains(r.out, `"ok":true`) {
		t.Fatalf("auth test: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: e}, "zones", "list", "-o", "json")
	if r.code != 0 || !strings.Contains(r.out, "example.com") {
		t.Fatalf("zones list via token_file: %d\n%s", r.code, r.all())
	}

	// A group-readable token file is refused, like ssh does.
	os.Chmod(tf, 0o640)
	r = run(t, runOpts{env: e}, "zones", "list")
	if r.code != 1 || !strings.Contains(r.err, "too open") {
		t.Fatalf("0640 token file: %d\n%s", r.code, r.all())
	}
	os.Chmod(tf, 0o600)

	r = run(t, runOpts{env: e}, "auth", "login", "--token-command", "printf '%s\\n' "+tok)
	if r.code != 0 {
		t.Fatalf("login --token-command: %d\n%s", r.code, r.all())
	}
	cfg, _ = os.ReadFile(filepath.Join(cfgDir, "config.yaml"))
	if !strings.Contains(string(cfg), "token_command:") || strings.Contains(string(cfg), "token_file") {
		t.Fatalf("config = %s", cfg)
	}
	r = run(t, runOpts{env: e}, "auth", "login", "--token-command", "printf '%s\\n' wrong-token-value")
	if r.code != 1 || !strings.Contains(r.err, "401") {
		t.Fatalf("invalid token must fail validation: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: e}, "auth", "login")
	if r.code != 1 || !strings.Contains(r.err, "no terminal") {
		t.Fatalf("prompt without terminal: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: e}, "auth", "logout", "-o", "json")
	if r.code != 0 || !strings.Contains(r.out, "token_command") {
		t.Fatalf("logout: %d\n%s", r.code, r.all())
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "config.yaml")); err == nil {
		cfg, _ = os.ReadFile(filepath.Join(cfgDir, "config.yaml"))
		if strings.Contains(string(cfg), "token") {
			t.Fatalf("token source still in config: %s", cfg)
		}
	}
	r = run(t, runOpts{env: e}, "zones", "list")
	if r.code != 1 || !strings.Contains(r.err, "no API token configured") || !strings.Contains(r.err, "Hint:") {
		t.Fatalf("no token: %d\n%s", r.code, r.all())
	}
}

func TestRecordsSet(t *testing.T) {
	s := newAPI(t)
	e := apiEnv(s)
	mut := func() []mockapi.Request { return s.MutatingRequests() }

	r := run(t, runOpts{env: e}, "records", "set", "example.com", "www.example.com.", "A", "--value", "192.0.2.1", "--ttl", "300")
	if r.code != 0 || len(mut()) != 1 || mut()[0].Path != "/v1/zones/example.com/rrsets" {
		t.Fatalf("create: %d %+v\n%s", r.code, mut(), r.all())
	}
	r = run(t, runOpts{env: e}, "records", "set", "example.com", "www", "A", "--value", "192.0.2.1", "--ttl", "300")
	if r.code != 0 || len(mut()) != 1 || !strings.Contains(r.out, "already up to date") {
		t.Fatalf("no-op: %d %d\n%s", r.code, len(mut()), r.all())
	}
	// Replacing values removes 192.0.2.1: destructive, needs --yes.
	r = run(t, runOpts{env: e}, "records", "set", "example.com", "www", "A", "--value", "192.0.2.2", "--value", "192.0.2.3", "--ttl", "600")
	if r.code != 1 || len(mut()) != 1 || !strings.Contains(r.err, "without --yes") {
		t.Fatalf("replace without --yes: %d %d\n%s", r.code, len(mut()), r.all())
	}
	r = run(t, runOpts{env: e}, "records", "set", "example.com", "www", "A", "--value", "192.0.2.2", "--value", "192.0.2.3", "--ttl", "600", "--yes")
	if r.code != 0 || len(mut()) != 3 || !strings.Contains(r.out, "192.0.2.1") {
		t.Fatalf("update: %d %d\n%s", r.code, len(mut()), r.all())
	}
	// Adding a value only is not destructive.
	r = run(t, runOpts{env: e}, "records", "set", "example.com", "www", "A", "--value", "192.0.2.2", "--value", "192.0.2.3", "--value", "192.0.2.4")
	if r.code != 0 || len(mut()) != 4 {
		t.Fatalf("additive set: %d %d\n%s", r.code, len(mut()), r.all())
	}
	if !strings.HasSuffix(mut()[1].Path, "/set_records") || !strings.HasSuffix(mut()[2].Path, "/change_ttl") || strings.TrimSpace(string(mut()[2].Body)) != `{"ttl":600}` {
		t.Fatalf("calls = %s %s %s", mut()[1].Path, mut()[2].Path, mut()[2].Body)
	}
	r = run(t, runOpts{env: e}, "records", "set", "example.com", "@", "TXT", "--value", "v=spf1 include:_spf.example.net -all")
	if got := s.RRSet("example.com", "@", "TXT"); r.code != 0 || got.Records[0].Value != `"v=spf1 include:_spf.example.net -all"` {
		t.Fatalf("TXT: %d %+v\n%s", r.code, got, r.all())
	}
	r = run(t, runOpts{env: e}, "records", "set", "example.com", "blog", "CNAME", "--value", "hosting.example.net")
	if got := s.RRSet("example.com", "blog", "CNAME"); r.code != 0 || got.Records[0].Value != "hosting.example.net." {
		t.Fatalf("CNAME: %d %+v\n%s", r.code, got, r.all())
	}
	r = run(t, runOpts{env: e}, "records", "set", "example.com", "@", "MX", "--value", "10 mail", "--value", "20 mx.example.net")
	got := s.RRSet("example.com", "@", "MX")
	if r.code != 0 || got.Records[0].Value != "10 mail.example.com." || got.Records[1].Value != "20 mx.example.net." {
		t.Fatalf("MX: %d %+v\n%s", r.code, got, r.all())
	}
	// remove matches semantically and sends the live value string.
	r = run(t, runOpts{env: e}, "records", "remove", "example.com", "@", "MX", "--value", "20 MX.example.net.", "--yes")
	if got := s.RRSet("example.com", "@", "MX"); r.code != 0 || len(got.Records) != 1 {
		t.Fatalf("remove: %d %+v\n%s", r.code, got, r.all())
	}
	r = run(t, runOpts{env: e}, "records", "set", "example.com", "x.example.org.", "A", "--value", "192.0.2.1")
	if r.code != 1 || !strings.Contains(r.err, "not inside zone") {
		t.Fatalf("out-of-zone name: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: e}, "records", "list", "example.com", "--type", "mx")
	if r.code != 0 || !strings.Contains(r.out, "10 mail.example.com.") || strings.Contains(r.out, "SOA") {
		t.Fatalf("list: %d\n%s", r.code, r.all())
	}
}

func TestZonesCreateFromFileSanitises(t *testing.T) {
	s := mockapi.New(tok)
	defer s.Close()
	r := run(t, runOpts{env: apiEnv(s)}, "zones", "create", "example.com", "--from-file", fx("google-example-com.zone"))
	if r.code != 0 {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	var body hcloud.CreateZoneOpts
	json.Unmarshal(s.MutatingRequests()[0].Body, &body)
	if len(body.RRSets) != 21 {
		t.Fatalf("rrsets sent = %d", len(body.RRSets))
	}
	for _, rs := range body.RRSets {
		if rs.Type == "SOA" || (rs.Type == "NS" && rs.Name == "@") || rs.TTL == nil {
			t.Fatalf("bad rrset sent: %+v", rs)
		}
	}
	if !strings.Contains(r.err, "dropped @/SOA") || !strings.Contains(r.err, "dropped @/NS") || !strings.Contains(r.err, "googledomains.com.") {
		t.Fatalf("dropped records not reported:\n%s", r.err)
	}
	if !strings.Contains(r.out, "hydrogen.ns.hetzner.com") {
		t.Fatalf("assigned NS not shown:\n%s", r.out)
	}
	if !strings.Contains(r.out, "hdnsctl delegation example.com' and check 'DS at parent: none'") {
		t.Fatalf("DS reminder not shown:\n%s", r.out)
	}
	if ns := s.RRSet("example.com", "@", "NS"); !strings.Contains(ns.Records[0].Value, "hetzner") {
		t.Fatalf("zone NS = %+v", ns)
	}
}

func TestZonesImportInjectsHetznerSOAAndNS(t *testing.T) {
	s := newAPI(t)
	s.AddRRSet("example.com", "stale", "A", nil, "192.0.2.200")
	e := apiEnv(s)
	r := run(t, runOpts{env: e}, "zones", "import", "example.com", fx("google-example-com.zone"))
	if r.code != 1 || !strings.Contains(r.err, "without --yes") {
		t.Fatalf("import without --yes: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{env: e}, "zones", "import", "example.com", fx("google-example-com.zone"), "--yes")
	if r.code != 0 {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	var body struct {
		Zonefile string `json:"zonefile"`
	}
	json.Unmarshal(s.MutatingRequests()[0].Body, &body)
	zf := body.Zonefile
	if strings.Contains(zf, "googledomains") || !strings.Contains(zf, "hydrogen.ns.hetzner.com.") || !strings.Contains(zf, "dns.hetzner.com.") || !strings.HasPrefix(zf, "$ORIGIN example.com.") {
		t.Fatalf("zonefile sent:\n%s", zf)
	}
	// The mock enforces the spec's import rules (SOA + assigned NS present).
	if s.RRSet("example.com", "stale", "A") != nil || s.RRSet("example.com", "www", "CNAME") == nil {
		t.Fatal("import did not replace the RRSets")
	}
	r = run(t, runOpts{env: e}, "plan", "example.com", "-f", fx("example-com-variant.zone"), "--prune")
	if !strings.Contains(r.out, "No changes") {
		t.Fatalf("plan after import:\n%s", r.all())
	}
}

func TestZonesCommands(t *testing.T) {
	s := newAPI(t)
	e := apiEnv(s)
	r := run(t, runOpts{env: e}, "zones", "list")
	if r.code != 0 || !strings.Contains(r.out, "example.com") || !strings.Contains(r.out, "DELEGATION") {
		t.Fatalf("list: %s", r.all())
	}
	r = run(t, runOpts{env: e}, "zones", "nameservers", "example.com")
	if r.code != 0 || !strings.Contains(r.out, "oxygen.ns.hetzner.com") {
		t.Fatalf("nameservers: %s", r.all())
	}
	r = run(t, runOpts{env: e}, "zones", "get", "example.com", "-o", "yaml")
	if r.code != 0 || !strings.Contains(r.out, "name: example.com") {
		t.Fatalf("get: %s", r.all())
	}
	out := filepath.Join(t.TempDir(), "export.zone")
	r = run(t, runOpts{env: e}, "zones", "export", "example.com", "-f", out)
	b, _ := os.ReadFile(out)
	if r.code != 0 || !strings.Contains(string(b), "$ORIGIN") {
		t.Fatalf("export: %s", r.all())
	}
	r = run(t, runOpts{env: e}, "zones", "protect", "example.com")
	if r.code != 0 {
		t.Fatalf("protect: %s", r.all())
	}
	r = run(t, runOpts{env: e}, "zones", "delete", "example.com", "--yes")
	if r.code != 1 || !strings.Contains(r.err, "protected") {
		t.Fatalf("delete protected: %d %s", r.code, r.all())
	}
	run(t, runOpts{env: e}, "zones", "unprotect", "example.com")
	r = run(t, runOpts{env: e}, "zones", "delete", "example.com", "--yes")
	if r.code != 0 {
		t.Fatalf("delete: %s", r.all())
	}
	r = run(t, runOpts{env: agentEnv(s)}, "zones", "list")
	env := envelope(t, r.out)
	if env["success"] != true || env["command"] != "hdnsctl zones list" {
		t.Fatalf("agent list: %v", env)
	}
}

func TestApplyActionFailureIsReported(t *testing.T) {
	s := newAPI(t)
	s.ActionMode = mockapi.ActionsFail
	s.PollsToFinish = 1
	f := filepath.Join(t.TempDir(), "z.zone")
	os.WriteFile(f, []byte("a 300 IN A 192.0.2.1\nb 300 IN A 192.0.2.2\n"), 0o600)
	r := run(t, runOpts{env: agentEnv(s)}, "apply", "example.com", "-f", f, "--yes")
	if r.code != 1 {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	env := envelope(t, r.out)
	if env["success"] != false || !strings.Contains(env["error"].(string), "action_failed") || env["data"] == nil {
		t.Fatalf("envelope = %v", env)
	}
}

func TestVerifyCommand(t *testing.T) {
	src, _ := os.ReadFile(fx("google-example-com.zone"))
	addr := dnstest.Serve(t, dnstest.LoadZone(t, "example.com", string(src)))
	r := run(t, runOpts{}, "verify", "example.com", "-f", fx("google-example-com.zone"), "--server", addr)
	if r.code != 0 || !strings.Contains(r.out, "21 ok, 0 failed") || !strings.Contains(r.out, "Not checked: @/SOA") {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{}, "verify", "example.com", "-f", fx("example-com-variant.zone"), "--server", addr)
	if r.code != 0 {
		t.Fatalf("variant: %d\n%s", r.code, r.all())
	}
	bad := filepath.Join(t.TempDir(), "bad.zone")
	os.WriteFile(bad, []byte("@ 300 IN A 192.0.2.11\nwww 600 IN CNAME example.com.\nnew 300 IN A 192.0.2.1\n"), 0o600)
	r = run(t, runOpts{env: map[string]string{"HDNSCTL_AGENT_MODE": "1"}}, "verify", "example.com", "-f", bad, "--server", addr)
	if r.code != 1 {
		t.Fatalf("mismatch exit: %d\n%s", r.code, r.all())
	}
	env := envelope(t, r.out)
	data := env["data"].(map[string]any)
	if env["success"] != false || data["failed"].(float64) != 3 {
		t.Fatalf("envelope = %v", env)
	}
	r = run(t, runOpts{}, "verify", "example.com", "-f", bad)
	if r.code != 1 || !strings.Contains(r.err, "no server") {
		t.Fatalf("no server: %d\n%s", r.code, r.all())
	}
}

func TestVerifyHetznerUsesAssignedNS(t *testing.T) {
	src, _ := os.ReadFile(fx("google-example-org.zone"))
	addr := dnstest.Serve(t, dnstest.LoadZone(t, "example.org", string(src)))
	s := mockapi.New(tok)
	defer s.Close()
	s.AddZone("example.org", 3600)
	var asked []string
	r := run(t, runOpts{env: apiEnv(s), setup: func(a *App) {
		a.dnsHook = func(c *dnsq.Client) {
			c.HostAddrs = func(ctx context.Context, host string) ([]string, error) {
				asked = append(asked, host)
				return []string{addr}, nil
			}
		}
	}}, "verify", "example.org", "-f", fx("google-example-org.zone"), "--hetzner")
	if r.code != 0 || len(asked) != 3 || asked[0] != "hydrogen.ns.hetzner.com" {
		t.Fatalf("%d asked=%v\n%s", r.code, asked, r.all())
	}
	if len(s.MutatingRequests()) != 0 {
		t.Fatal("verify mutated the API")
	}
}

func TestCaptureCommand(t *testing.T) {
	src, _ := os.ReadFile(fx("google-example-com.zone"))
	addr := dnstest.Serve(t, dnstest.LoadZone(t, "example.com", string(src)))
	r := run(t, runOpts{}, "capture", "example.com", "--server", addr, "--names", "em2,link", "--names-file", writeTemp(t, "# extra\nurl9100\n"))
	if r.code != 0 {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	for _, want := range []string{"CANNOT enumerate", "$ORIGIN example.com.", "www\t300\tIN\tCNAME\texample.com.", "em2\t300\tIN\tCNAME", "url9100\t300\tIN\tCNAME\tsendgrid.net."} {
		if !strings.Contains(r.out, want) {
			t.Errorf("capture output lacks %q", want)
		}
	}
	r = run(t, runOpts{}, "capture", "example.com", "--server", addr, "--only-names", "--names", "@", "--types", "MX", "-o", "json")
	var res dnsq.CaptureResult
	if err := json.Unmarshal([]byte(r.out), &res); err != nil || res.Queries != 1 || len(res.RRSets) != 1 {
		t.Fatalf("json capture: %v\n%s", err, r.all())
	}
}

func writeTemp(t *testing.T, content string) string {
	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, []byte(content), 0o600)
	return p
}

func TestDelegationCommand(t *testing.T) {
	// One server plays resolver (NS of com.), parent (referral) and child.
	zone := dnstest.LoadZone(t, ".", `
com. 172800 IN NS a.gtld-servers.test.
example.com. 3600 IN SOA hydrogen.ns.hetzner.com. dns.hetzner.com. 2026010100 86400 10800 3600000 3600
example.com. 3600 IN NS hydrogen.ns.hetzner.com.
example.com. 3600 IN NS oxygen.ns.hetzner.com.
example.com. 3600 IN NS helium.ns.hetzner.de.
other.com. 3600 IN SOA ns1.example.net. hostmaster.example.net. 1 7200 3600 1209600 300
other.com. 3600 IN NS ns1.example.net.
`)
	addr := dnstest.Serve(t, zone)
	setup := func(a *App) {
		a.dnsHook = func(c *dnsq.Client) {
			c.HostAddrs = func(ctx context.Context, host string) ([]string, error) { return []string{addr}, nil }
		}
	}
	r := run(t, runOpts{setup: setup}, "delegation", "example.com", "--resolver", addr, "--expect-hetzner")
	if r.code != 0 || !strings.Contains(r.out, "Delegated to Hetzner: true") {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	if !strings.Contains(r.out, "DS at parent:         none") || strings.Contains(r.err, "Warning:") {
		t.Fatalf("no DS expected, no warning:\n%s", r.all())
	}
	r = run(t, runOpts{setup: setup, env: map[string]string{"HDNSCTL_AGENT_MODE": "1"}}, "delegation", "other.com", "--resolver", addr, "--expect-hetzner")
	if r.code != 1 {
		t.Fatalf("non-hetzner with --expect-hetzner: %d\n%s", r.code, r.all())
	}
	env := envelope(t, r.out)
	if env["success"] != false || !strings.Contains(env["error"].(string), "not delegated to Hetzner") {
		t.Fatalf("envelope = %v", env)
	}
	r = run(t, runOpts{setup: setup}, "delegation", "other.com", "--resolver", addr)
	if r.code != 0 {
		t.Fatalf("without --expect-hetzner: %d\n%s", r.code, r.all())
	}
	r = run(t, runOpts{setup: setup}, "delegation", "--help")
	if !strings.Contains(r.out, "28 days") {
		t.Fatal("help must mention the 28-day rule")
	}
}

// dsSetup serves a root-like zone where signed.com is delegated to Hetzner
// with a DS left at the parent, and pending.com is delegated elsewhere with
// a DS (a signed domain about to move to Hetzner).
func dsSetup(t *testing.T) (string, func(*App)) {
	zone := dnstest.LoadZone(t, ".", `
com. 172800 IN NS a.gtld-servers.test.
signed.com. 3600 IN SOA hydrogen.ns.hetzner.com. dns.hetzner.com. 1 86400 10800 3600000 3600
signed.com. 3600 IN NS hydrogen.ns.hetzner.com.
signed.com. 3600 IN NS oxygen.ns.hetzner.com.
signed.com. 3600 IN NS helium.ns.hetzner.de.
signed.com. 86400 IN DS 12345 13 2 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855
pending.com. 3600 IN SOA ns1.example.net. hostmaster.example.net. 1 7200 3600 1209600 300
pending.com. 3600 IN NS ns1.example.net.
pending.com. 86400 IN DS 54321 8 2 2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824
`)
	addr := dnstest.Serve(t, zone)
	return addr, func(a *App) {
		a.dnsHook = func(c *dnsq.Client) {
			c.HostAddrs = func(ctx context.Context, host string) ([]string, error) { return []string{addr}, nil }
		}
	}
}

func TestDelegationDSBeforeSwitch(t *testing.T) {
	addr, setup := dsSetup(t)
	// Report: exit 0, DS shown on stdout, warning on stderr.
	r := run(t, runOpts{setup: setup}, "delegation", "pending.com", "--resolver", addr)
	if r.code != 0 {
		t.Fatalf("%d\n%s", r.code, r.all())
	}
	for _, want := range []string{"DS at parent:", "key tag 54321 alg 8", "TTL 86400s = 24h0m0s", "54321 8 2 2cf24dba"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.out)
		}
	}
	for _, want := range []string{"Warning:", "Hetzner DNS does not sign zones", "SERVFAIL", "disable DNSSEC", "wait the DS TTL (86400s = 24h0m0s)"} {
		if !strings.Contains(r.err, want) {
			t.Errorf("stderr lacks %q:\n%s", want, r.err)
		}
	}
	// -o json: stdout stays parseable, the DS is in the data.
	r = run(t, runOpts{setup: setup}, "delegation", "pending.com", "--resolver", addr, "-o", "json")
	var data map[string]any
	if err := json.Unmarshal([]byte(r.out), &data); err != nil || data["ds_status"] != "present" || data["dnssec_signed_delegation"] != true {
		t.Fatalf("json: %v\n%s", err, r.all())
	}
	// --expect-hetzner, not delegated yet: the hint is "remove the DS first".
	r = run(t, runOpts{setup: setup, env: map[string]string{"HDNSCTL_AGENT_MODE": "1"}}, "delegation", "pending.com", "--resolver", addr, "--expect-hetzner")
	if r.code != 1 {
		t.Fatalf("exit %d\n%s", r.code, r.all())
	}
	env := envelope(t, r.out)
	if env["success"] != false || !strings.Contains(env["error"].(string), "not delegated to Hetzner") || !strings.Contains(env["hint"].(string), "disable DNSSEC") {
		t.Fatalf("envelope = %v", env)
	}
	d := env["data"].(map[string]any)
	ds := d["ds"].([]any)
	if d["ds_status"] != "present" || len(ds) != 1 || ds[0].(map[string]any)["key_tag"] != float64(54321) || len(d["warnings"].([]any)) != 1 {
		t.Fatalf("data = %v", d)
	}
}

func TestDelegationDSAfterSwitchFails(t *testing.T) {
	addr, setup := dsSetup(t)
	agent := map[string]string{"HDNSCTL_AGENT_MODE": "1"}
	// Without --expect-hetzner: a report (exit 0) with the warning in the hint.
	r := run(t, runOpts{setup: setup, env: agent}, "delegation", "signed.com", "--resolver", addr)
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.all())
	}
	env := envelope(t, r.out)
	if env["success"] != true || !strings.Contains(env["hint"].(string), "SERVFAIL") {
		t.Fatalf("envelope = %v", env)
	}
	// --expect-hetzner: delegated to Hetzner and authoritative, but the DS
	// left at the parent is an outage.
	r = run(t, runOpts{setup: setup, env: agent}, "delegation", "signed.com", "--resolver", addr, "--expect-hetzner")
	if r.code != 1 {
		t.Fatalf("exit %d\n%s", r.code, r.all())
	}
	env = envelope(t, r.out)
	if env["success"] != false || !strings.Contains(env["error"].(string), "still publishes a DS") || !strings.Contains(env["error"].(string), "key tag 12345 alg 13") || !strings.Contains(env["hint"].(string), "disable DNSSEC") {
		t.Fatalf("envelope = %v", env)
	}
	r = run(t, runOpts{setup: setup}, "delegation", "signed.com", "--resolver", addr, "--expect-hetzner")
	if r.code != 1 || !strings.Contains(r.out, "Delegated to Hetzner: true") || !strings.Contains(r.err, "Error:") || !strings.Contains(r.err, "still publishes a DS") {
		t.Fatalf("table: %d\n%s", r.code, r.all())
	}
}

func TestDelegationDSUnknownIsAWarningOnly(t *testing.T) {
	zone := dnstest.LoadZone(t, ".", `
com. 172800 IN NS a.gtld-servers.test.
example.com. 3600 IN SOA hydrogen.ns.hetzner.com. dns.hetzner.com. 1 86400 10800 3600000 3600
example.com. 3600 IN NS hydrogen.ns.hetzner.com.
example.com. 3600 IN NS helium.ns.hetzner.de.
`)
	// The parent refuses DS queries.
	addr := dnstest.Serve(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if r.Question[0].Qtype == dns.TypeDS {
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeRefused)
			w.WriteMsg(m)
			return
		}
		zone.ServeDNS(w, r)
	}))
	setup := func(a *App) {
		a.dnsHook = func(c *dnsq.Client) {
			c.HostAddrs = func(ctx context.Context, host string) ([]string, error) { return []string{addr}, nil }
		}
	}
	r := run(t, runOpts{setup: setup}, "delegation", "example.com", "--resolver", addr, "--expect-hetzner")
	if r.code != 0 {
		t.Fatalf("unknown DS must not fail: %d\n%s", r.code, r.all())
	}
	if !strings.Contains(r.out, "DS at parent:         unknown") || !strings.Contains(r.out, "REFUSED") || !strings.Contains(r.err, "could not read the DS") {
		t.Fatalf("%s", r.all())
	}
	r = run(t, runOpts{setup: setup, env: map[string]string{"HDNSCTL_AGENT_MODE": "1"}}, "delegation", "example.com", "--resolver", addr)
	env := envelope(t, r.out)
	if env["success"] != true || env["data"].(map[string]any)["ds_status"] != "unknown" || !strings.Contains(env["hint"].(string), "could not read the DS") {
		t.Fatalf("envelope = %v", env)
	}
}

func TestVersionAndCompletion(t *testing.T) {
	r := run(t, runOpts{}, "version")
	if r.code != 0 || !strings.Contains(r.out, "hdnsctl test") {
		t.Fatalf("%s", r.all())
	}
	r = run(t, runOpts{}, "completion", "bash")
	if r.code != 0 || !strings.Contains(r.out, "hdnsctl") {
		t.Fatalf("completion: %d", r.code)
	}
	r = run(t, runOpts{}, "-o", "xml", "version")
	if r.code != 1 || !strings.Contains(r.err, "unknown output format") {
		t.Fatalf("bad format: %d %s", r.code, r.all())
	}
}
