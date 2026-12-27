package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/audit"
	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/mcpserver"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

// logEvents writes events to the harness's audit log.
func (h *harness) logEvents(evs ...audit.Event) {
	h.t.Helper()
	loc, err := config.DefaultLocations(h.cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	lg, err := audit.Open(audit.Options{Dir: mcpserver.AuditDir(loc)})
	if err != nil {
		h.t.Fatal(err)
	}
	defer lg.Close()
	for _, e := range evs {
		if err := lg.Log(e); err != nil {
			h.t.Fatal(err)
		}
	}
}

func refused(client, op, code, path string) audit.Event {
	return audit.Event{Client: client, Operation: op, Decision: "deny", Code: code, ResolvedPath: path}
}

func times(n int, e audit.Event) []audit.Event {
	out := make([]audit.Event, n)
	for i := range out {
		out[i] = e
	}
	return out
}

func TestAuditSummary(t *testing.T) {
	h := newHarness(t)
	h.mustRun("init")
	if out := h.mustRun("audit", "summary"); !strings.Contains(out, "None.") {
		t.Fatal(out)
	}
	read := audit.Event{Client: "a", Request: "r1", Operation: "read", Decision: "allow", ResolvedPath: "/w/x.txt"}
	start := read
	start.Decision = audit.DecisionStarted
	lost := start
	lost.Request = "r2"
	old := refused("old", "read", "NO_MATCHING_RULE", "/old")
	old.Time = time.Now().Add(-8 * 24 * time.Hour)
	h.logEvents(old, start, read, lost, refused("a", "read", "SENSITIVE_PATH", "/w/.env"), refused("a", "read", "SENSITIVE_PATH", "/w/.env"),
		audit.Event{Client: "b", Request: "r3", Operation: "read", Decision: "approval_required", ResolvedPath: "/z"},
		audit.Event{Client: "b", Operation: "approval", Decision: "approved", ResolvedPath: "/z"})

	var s auditSummary
	if err := json.Unmarshal([]byte(h.mustRun("audit", "summary", "--json")), &s); err != nil {
		t.Fatal(err)
	}
	want := []clientTotals{{Client: "a", Requests: 4, Allowed: 1, Refused: 2, Unfinished: 1}, {Client: "b", Requests: 1, Asked: 1}}
	if len(s.Clients) != 2 || s.Clients[0] != want[0] || s.Clients[1] != want[1] {
		t.Fatalf("clients: %+v", s.Clients)
	}
	if len(s.Used) != 1 || s.Used[0].Count != 1 || len(s.Refused) != 1 || s.Refused[0].Count != 2 || s.Answers["approved"] != 1 {
		t.Fatalf("%+v", s)
	}
	out := h.mustRun("audit", "summary")
	if !strings.Contains(out, "SENSITIVE_PATH") || !strings.Contains(out, "1 approved") || strings.Contains(out, "/old") {
		t.Fatal(out)
	}
	if out := h.mustRun("audit", "summary", "--since", "240h"); !strings.Contains(out, "/old") {
		t.Fatal(out)
	}
}

func TestSuggestRules(t *testing.T) {
	h := newHarness(t)
	home := filepath.Join(h.dir, "home")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	h.mustRun("init")
	h.mustRun("clients", "add", "a")
	dir := func(name string) string {
		d := filepath.Join(home, name)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		return d
	}
	docs, notes, few, no, said, secret, covered := dir("docs"), dir("my notes"), dir("few"), dir("no"), dir("said"), dir(".ssh"), dir("covered")
	h.mustRun("permissions", "grant", "--client", "a", "--path", no, "--access", "deny")
	h.tty, h.in = true, "yes\n"
	h.mustRun("permissions", "grant", "--client", "a", "--path", covered, "--access", "read_only")
	h.tty = false

	const noRule = policy.CodeNoRule
	var evs []audit.Event
	evs = append(evs, times(4, refused("a", "read", noRule, filepath.Join(docs, "x.txt")))...)
	evs = append(evs, times(3, refused("a", "delete", noRule, filepath.Join(notes, "new.txt")))...)
	evs = append(evs, times(2, refused("a", "read", noRule, filepath.Join(few, "x")))...)
	evs = append(evs, times(5, refused("a", "read", policy.CodeDenyRule, filepath.Join(no, "x")))...)
	evs = append(evs, times(5, refused("a", "read", noRule, filepath.Join(no, "x")))...) // from before the deny rule
	evs = append(evs, times(5, refused("a", "read", noRule, filepath.Join(said, "x")))...)
	evs = append(evs, audit.Event{Client: "a", Operation: "approval", Decision: "denied", ResolvedPath: filepath.Join(said, "y")})
	evs = append(evs, times(5, refused("a", "read", noRule, filepath.Join(secret, "id")))...)
	evs = append(evs, times(5, refused("a", "read", noRule, filepath.Join(covered, "x")))...)
	evs = append(evs, times(5, refused("a", "read", noRule, filepath.Join(home, "x")))...) // the home folder is too broad
	evs = append(evs, times(5, refused("a", "read", noRule, filepath.Join(home, "gone", "x")))...)
	evs = append(evs, times(5, refused("unknown", "read", noRule, filepath.Join(docs, "x")))...)
	h.logEvents(evs...)

	loc, _ := config.DefaultLocations(h.cfg)
	cfg, err := config.Load(h.cfg, policy.OperationNames())
	if err != nil {
		t.Fatal(err)
	}
	logged, _ := audit.Read(mcpserver.AuditDir(loc), audit.Filter{})
	got := suggestRules(cfg, loc, logged, 3)
	want := []suggestion{{"a", docs, config.AccessReadOnly, 4}, {"a", notes, config.AccessReadWriteNoDelete, 3}}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if cfg.Clients["a"].AskForAccess {
		t.Fatal("the configuration was changed")
	}
	before, _ := os.ReadFile(h.cfg)
	out := h.mustRun("permissions", "suggest")
	after, _ := os.ReadFile(h.cfg)
	if !strings.Contains(out, "--access read_only") || !strings.Contains(out, "'"+notes+"'") || string(before) != string(after) {
		t.Fatal(out)
	}
	if out := h.mustRun("permissions", "suggest", "--min", "10"); !strings.Contains(out, "No suggestions") {
		t.Fatal(out)
	}
}

func TestPresets(t *testing.T) {
	h := newHarness(t)
	h.mustRun("init")
	h.mustRun("clients", "add", "a")
	if out := h.mustRun("permissions", "presets"); !strings.Contains(out, "coding") {
		t.Fatal(out)
	}
	proj := filepath.Join(h.dir, "proj")
	if err := os.MkdirAll(filepath.Join(proj, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, code := h.run("permissions", "preset", "coding", "--client", "a", "--path", proj); code == 0 || !strings.Contains(out, "interactively") {
		t.Fatalf("applied without a terminal: %s", out)
	}
	h.tty = true
	for _, bad := range [][]string{{"nope", "--path", proj}, {"coding", "--path", filepath.Join(h.dir, "missing")}, {"coding", "--path", proj, "--access", "full_access"}} {
		h.in = "yes\n"
		if out, code := h.run(append([]string{"permissions", "preset", "--client", "a"}, bad...)...); code == 0 {
			t.Fatalf("%v accepted: %s", bad, out)
		}
	}
	check := func(op, path, want string) {
		t.Helper()
		if out := h.mustRun("permissions", "check", "--client", "a", "--operation", op, "--path", path); !strings.HasPrefix(out, want) {
			t.Fatalf("%s %s: %s", op, path, out)
		}
	}
	h.in = "yes\n"
	out := h.mustRun("permissions", "preset", "coding", "--client", "a", "--path", proj)
	if !strings.Contains(out, "Deny client") || !strings.Contains(out, "asks for your approval: [delete move]") {
		t.Fatal(out)
	}
	check("write", filepath.Join(proj, "x"), "ALLOWED")
	check("read", filepath.Join(proj, ".git", "config"), "DENIED")
	h.in = "yes\n"
	h.mustRun("permissions", "preset", "add-only", "--client", "a", "--path", proj)
	check("create_file", filepath.Join(proj, "x"), "ALLOWED")
	check("write", filepath.Join(proj, "x"), "DENIED")
	h.in = "yes\n"
	h.mustRun("permissions", "preset", "documents", "--client", "a", "--path", proj)
	check("read", filepath.Join(proj, "x"), "ALLOWED")
	check("create_file", filepath.Join(proj, "x"), "DENIED")
}
