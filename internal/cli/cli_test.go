package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/platform"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

type harness struct {
	t   *testing.T
	dir string
	cfg string
	tty bool
	in  string
}

func newHarness(t *testing.T) *harness {
	d, _ := filepath.EvalSymlinks(t.TempDir())
	return &harness{t: t, dir: d, cfg: filepath.Join(d, "cfg", "config.yaml")}
}

func (h *harness) run(args ...string) (string, int) {
	var out, errb bytes.Buffer
	a := &App{In: strings.NewReader(h.in), Out: &out, Err: &errb, IsTTY: func() bool { return h.tty },
		Executable: func() (string, error) { return os.Executable() }}
	code := a.Run(append(args, "--config", h.cfg))
	return out.String() + errb.String(), code
}

func (h *harness) mustRun(args ...string) string {
	h.t.Helper()
	out, code := h.run(args...)
	if code != 0 {
		h.t.Fatalf("%v: exit %d: %s", args, code, out)
	}
	return out
}

func TestCLILifecycle(t *testing.T) {
	h := newHarness(t)
	t.Setenv("USERPROFILE", h.dir) // Windows home
	t.Setenv("HOME", h.dir)        // doctor inspects platform configs under HOME: keep it synthetic
	work := filepath.Join(h.dir, "work")
	os.MkdirAll(work, 0o755)
	h.mustRun("init")
	if fi, _ := os.Stat(h.cfg); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %v", fi.Mode().Perm())
	}
	if out, code := h.run("init"); code == 0 {
		t.Fatalf("init overwrote: %s", out)
	}
	h.mustRun("config", "validate")
	h.mustRun("clients", "add", "claude-desktop", "--description", "test")
	// Granting without an interactive terminal is refused.
	if out, code := h.run("permissions", "grant", "--client", "claude-desktop", "--path", work, "--access", "read_write"); code == 0 || !strings.Contains(out, "interactively") {
		t.Fatalf("non-tty grant: %d %s", code, out)
	}
	h.tty, h.in = true, "no\n"
	if _, code := h.run("permissions", "grant", "--client", "claude-desktop", "--path", work, "--access", "read_write"); code == 0 {
		t.Fatal("unconfirmed grant applied")
	}
	h.in = "yes\n"
	h.mustRun("permissions", "grant", "--client", "claude-desktop", "--path", work, "--access", "read_write")
	h.tty = false
	// Deny rules need no confirmation (they reduce privilege).
	h.mustRun("permissions", "grant", "--client", "claude-desktop", "--path", filepath.Join(work, "private"), "--access", "deny")
	out := h.mustRun("permissions", "check", "--client", "claude-desktop", "--path", filepath.Join(work, "x.txt"), "--operation", "write")
	if !strings.HasPrefix(out, "ALLOWED") {
		t.Fatal(out)
	}
	out = h.mustRun("permissions", "check", "--client", "claude-desktop", "--path", filepath.Join(work, "private", "x"), "--operation", "read")
	if !strings.HasPrefix(out, "DENIED") || !strings.Contains(out, "DENIED_BY_RULE") {
		t.Fatal(out)
	}
	out = h.mustRun("permissions", "check", "--client", "claude-desktop", "--path", filepath.Join(h.cfg), "--operation", "read")
	if !strings.Contains(out, "HARD_BOUNDARY") {
		t.Fatal(out)
	}
	h.mustRun("permissions", "list")
	h.mustRun("permissions", "revoke", "--client", "claude-desktop", "--path", work)
	out = h.mustRun("permissions", "check", "--client", "claude-desktop", "--path", filepath.Join(work, "x.txt"), "--operation", "read")
	if !strings.Contains(out, "NO_MATCHING_RULE") {
		t.Fatal(out)
	}
	// Backups were kept for every modification.
	bs, _ := config.ListBackups(h.cfg)
	if len(bs) < 3 {
		t.Fatalf("backups: %v", bs)
	}
	// Disabling needs no confirmation; enabling does.
	h.mustRun("clients", "disable", "claude-desktop")
	if _, code := h.run("clients", "enable", "claude-desktop"); code == 0 {
		t.Fatal("enable without tty")
	}
	// config show redacts token hashes.
	h.tty, h.in = true, "yes\n"
	tokOut := h.mustRun("clients", "token-create", "claude-desktop")
	h.tty = false
	if !strings.Contains(tokOut, "afa_") {
		t.Fatal(tokOut)
	}
	if show := h.mustRun("config", "show"); !strings.Contains(show, "<redacted>") {
		t.Fatal("token hash not redacted")
	}
	h.mustRun("doctor")
}

func TestApprovalsCLIRequiresTTY(t *testing.T) {
	h := newHarness(t)
	h.mustRun("init")
	h.mustRun("clients", "add", "c")
	loc, _ := config.DefaultLocations(h.cfg)
	cfg, _ := config.Load(h.cfg, policy.OperationNames())
	st := approval.NewStore(filepath.Join(loc.StateDir, "approvals"), cfg.Approvals.TTL.Duration)
	work := filepath.Join(h.dir, "w")
	os.MkdirAll(work, 0o755)
	r, err := st.Create(approval.Request{Kind: approval.KindPermission, Client: "c", Paths: []string{work}, RequestedAccess: "read_only", Reason: "need it", Binding: "x"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	out := h.mustRun("approvals", "list")
	if !strings.Contains(out, r.ID) {
		t.Fatal(out)
	}
	if _, code := h.run("approvals", "approve", r.ID); code == 0 {
		t.Fatal("approved without tty")
	}
	h.tty, h.in = true, "yes\n"
	h.mustRun("approvals", "approve", r.ID)
	cfg, _ = config.Load(h.cfg, policy.OperationNames())
	if len(cfg.Clients["c"].Directories) != 1 || cfg.Clients["c"].Directories[0].Access != config.AccessReadOnly {
		t.Fatalf("permission not applied: %+v", cfg.Clients["c"])
	}
	if got, _ := st.Get(r.ID); got.Status != approval.StatusApproved {
		t.Fatal(got.Status)
	}
}

func TestSetupMergePreservesExistingServers(t *testing.T) {
	p, _ := platform.Get("claude-desktop")
	existing := []byte(`{"mcpServers":{"other":{"command":"x"}},"globalShortcut":"Ctrl+Space"}`)
	merged, err := p.Merge(existing, "/bin/ai-filesystem-access", "files", "claude-desktop", false)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	json.Unmarshal(merged, &doc)
	srv := doc["mcpServers"].(map[string]any)
	if _, ok := srv["other"]; !ok || doc["globalShortcut"] != "Ctrl+Space" {
		t.Fatalf("lost settings: %s", merged)
	}
	if _, err := p.Merge(merged, "/bin/ai-filesystem-access", "files", "claude-desktop", false); err == nil {
		t.Fatal("duplicate server name accepted")
	}
	if _, err := p.Merge([]byte("{not json"), "/b", "files", "c", false); err == nil {
		t.Fatal("invalid json accepted")
	}
}

func TestSetupApplyWithBackupAndRollback(t *testing.T) {
	h := newHarness(t)
	h.mustRun("init")
	home := filepath.Join(h.dir, "home")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	kiroCfg := filepath.Join(home, ".kiro", "settings", "mcp.json")
	os.MkdirAll(filepath.Dir(kiroCfg), 0o700)
	orig := `{"mcpServers":{"keep":{"command":"k"}}}`
	os.WriteFile(kiroCfg, []byte(orig), 0o600)
	if _, code := h.run("setup", "kiro", "--apply"); code == 0 {
		t.Fatal("apply without tty")
	}
	h.tty, h.in = true, "yes\n"
	h.mustRun("setup", "kiro", "--apply")
	b, _ := os.ReadFile(kiroCfg)
	if !strings.Contains(string(b), `"keep"`) || !strings.Contains(string(b), `"files"`) {
		t.Fatalf("merge: %s", b)
	}
	time.Sleep(1100 * time.Millisecond) // distinct backup timestamp
	h.in = "yes\n"
	h.mustRun("setup", "kiro", "--rollback")
	b, _ = os.ReadFile(kiroCfg)
	if string(b) != orig {
		t.Fatalf("rollback: %s", b)
	}
}
