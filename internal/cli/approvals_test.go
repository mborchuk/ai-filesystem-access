package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/audit"
	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/mcpserver"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

type askHarness struct {
	*harness
	loc    config.Locations
	store  *approval.Store
	grants *approval.GrantStore
	file   string
}

func newAskHarness(t *testing.T) *askHarness {
	h := newHarness(t)
	h.mustRun("init")
	h.mustRun("clients", "add", "c")
	loc, err := config.DefaultLocations(h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(h.cfg, policy.OperationNames())
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(h.dir, "f.txt")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &askHarness{h, loc, approval.NewStore(mcpserver.ApprovalsDir(loc), cfg.Approvals.TTL.Duration), approval.NewGrantStore(mcpserver.GrantsDir(loc)), f}
}

func (h *askHarness) request(path string) *approval.Request {
	h.t.Helper()
	r, err := h.store.Create(approval.Request{Kind: approval.KindAccess, Client: "c", Operation: "read", Paths: []string{path},
		RequestedAccess: "read_only", Exact: true, Binding: path}, 50)
	if err != nil {
		h.t.Fatal(err)
	}
	return r
}

func (h *askHarness) watch(in string) (string, int) {
	var out bytes.Buffer
	a := &App{In: strings.NewReader(in), Out: &out, Err: &out, IsTTY: func() bool { return h.tty }, pause: func() bool { return false }}
	code := a.Run([]string{"approvals", "watch", "--config", h.cfg})
	return out.String(), code
}

func TestClientsAskNeedsConfirmation(t *testing.T) {
	h := newAskHarness(t)
	if _, code := h.run("clients", "ask", "c", "on"); code == 0 {
		t.Fatal("ask mode enabled without a terminal")
	}
	h.tty, h.in = true, "yes\n"
	h.mustRun("clients", "ask", "c", "on")
	cfg, _ := config.Load(h.cfg, policy.OperationNames())
	if !cfg.Clients["c"].AskForAccess {
		t.Fatal("not enabled")
	}
	h.tty = false // turning it off only reduces access
	h.mustRun("clients", "ask", "c", "off")
	cfg, _ = config.Load(h.cfg, policy.OperationNames())
	if cfg.Clients["c"].AskForAccess {
		t.Fatal("not disabled")
	}
}

func TestApproveScopes(t *testing.T) {
	h := newAskHarness(t)
	if _, code := h.run("approvals", "approve", h.request(h.file).ID); code == 0 {
		t.Fatal("approved without tty")
	}
	h.tty, h.in = true, "yes\n"
	h.mustRun("approvals", "approve", h.request(h.file).ID)
	g := h.grants.Active("c")
	if len(g) != 1 || g[0].Once || !g[0].Exact || g[0].Expires.Sub(g[0].Created).Hours() != 1 {
		t.Fatalf("%+v", g)
	}
	h.mustRun("approvals", "revoke", g[0].ID)

	h.mustRun("approvals", "approve", h.request(h.file).ID, "--once")
	if g = h.grants.Active("c"); len(g) != 1 || !g[0].Once || strings.Join(g[0].Operations, ",") != "read" {
		t.Fatalf("%+v", g)
	}
	h.mustRun("approvals", "revoke", "--all")
	if len(h.grants.Active("")) != 0 {
		t.Fatal("not revoked")
	}
	for _, args := range [][]string{{"--for", "25h"}, {"--for", "-1h"}, {"--once", "--always"}} {
		if out, code := h.run(append([]string{"approvals", "approve", h.request(h.file).ID}, args...)...); code == 0 {
			t.Fatalf("%v accepted: %s", args, out)
		}
	}
	h.mustRun("approvals", "approve", h.request(h.file).ID, "--always")
	cfg, _ := config.Load(h.cfg, policy.OperationNames())
	d := cfg.Clients["c"].Directories
	if len(d) != 1 || !d[0].Exact || d[0].Path != h.file || len(h.grants.Active("")) != 0 {
		t.Fatalf("%+v", d)
	}
	// A configured rule now covers the path, so temporary access is refused.
	if out, code := h.run("approvals", "approve", h.request(h.file).ID); code == 0 || !strings.Contains(out, "--always") {
		t.Fatal(out)
	}
	evs, _ := audit.Read(mcpserver.AuditDir(h.loc), audit.Filter{Client: "c"})
	n := map[string]int{}
	for _, e := range evs {
		n[e.Decision]++
	}
	if n["approved"] != 3 || n["revoked"] != 2 {
		t.Fatalf("audit: %v", n)
	}
}

func TestApproveNeverLiftsDenyRule(t *testing.T) {
	h := newAskHarness(t)
	h.mustRun("permissions", "grant", "--client", "c", "--path", h.file, "--access", "deny")
	h.tty, h.in = true, "yes\n"
	if out, code := h.run("approvals", "approve", h.request(h.file).ID, "--always"); code == 0 || !strings.Contains(out, "deny rule") {
		t.Fatal(out)
	}
}

func TestApproveRefusesSwappedPath(t *testing.T) {
	h := newAskHarness(t)
	r := h.request(h.file)
	other := filepath.Join(h.dir, "other.txt")
	os.WriteFile(other, []byte("x"), 0o600)
	real := filepath.Join(h.dir, "sub")
	os.Mkdir(real, 0o700)
	link := filepath.Join(h.dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	r2 := h.request(filepath.Join(link, "x.txt"))
	h.tty, h.in = true, "yes\n"
	for _, scope := range []string{"--always", "--once"} {
		if out, code := h.run("approvals", "approve", r2.ID, scope); code == 0 {
			t.Fatal(out)
		}
	}
	h.mustRun("approvals", "approve", r.ID)
}

func TestWatch(t *testing.T) {
	h := newAskHarness(t)
	if _, code := h.watch(""); code == 0 {
		t.Fatal("watch ran without a terminal")
	}
	h.tty = true
	var rs []*approval.Request
	for _, n := range []string{"1", "2", "3", "4"} {
		p := filepath.Join(h.dir, n)
		os.WriteFile(p, []byte(n), 0o600)
		rs = append(rs, h.request(p))
	}
	// Anything but a whole word is asked again and approves nothing.
	out, code := h.watch("y\n\nyes\nonce\ntemp\ndeny\nskip\n")
	if code != 0 {
		t.Fatal(out)
	}
	if strings.Count(out, "Your answer:") != 7 {
		t.Fatal(out)
	}
	var st []string
	for _, r := range rs {
		cur, _ := h.store.Get(r.ID)
		st = append(st, cur.Status)
	}
	if strings.Join(st, ",") != "approved,approved,denied,pending" {
		t.Fatal(st, out)
	}
	if g := h.grants.Active("c"); len(g) != 2 {
		t.Fatalf("%+v", g)
	}
	// Closing the terminal leaves the rest undecided.
	if out, code := h.watch(""); code == 0 {
		t.Fatal(out)
	}
	if cur, _ := h.store.Get(rs[3].ID); cur.Status != approval.StatusPending {
		t.Fatal(cur.Status)
	}
}

func TestPromptHidesTerminalTricks(t *testing.T) {
	r := &approval.Request{Kind: approval.KindAccess, Operation: "read", Paths: []string{"/a/\x1b[2Jb\u202etxt\nstatus: ok"}, RequestedAccess: "read_only", Exact: true}
	for _, s := range []string{describe(r), summary(r)} {
		if strings.ContainsAny(s, "\x1b\u202e") || strings.Contains(s, "\nstatus: ok") {
			t.Fatalf("%q", s)
		}
	}
}

func TestSavedConfigStaysReadableByOlderServers(t *testing.T) {
	b, err := config.Default().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"grant_ttl", "ask_for_access", "exact"} {
		if strings.Contains(string(b), k) {
			t.Errorf("%s is written although unset", k)
		}
	}
}
