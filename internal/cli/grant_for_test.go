package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestGrantForEndsByItself(t *testing.T) {
	h := newHarness(t)
	home := filepath.Join(h.dir, "home")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	h.mustRun("init")
	h.mustRun("clients", "add", "a")
	proj, ruled, ssh := filepath.Join(home, "proj"), filepath.Join(home, "ruled"), filepath.Join(home, ".ssh")
	for _, d := range []string{filepath.Join(proj, "sub"), ruled, ssh} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(proj, "a.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	grant := func(path, access, dur string, more ...string) (string, int) {
		h.in = "yes\n"
		return h.run(append([]string{"permissions", "grant", "--client", "a", "--path", path, "--access", access, "--for", dur}, more...)...)
	}
	check := func(op, path, want string) {
		t.Helper()
		if out := h.mustRun("permissions", "check", "--client", "a", "--operation", op, "--path", path); !strings.HasPrefix(out, want) {
			t.Fatalf("%s %s: %s", op, path, out)
		}
	}
	if out, code := grant(proj, "read_only", "30m"); code == 0 || !strings.Contains(out, "interactively") {
		t.Fatalf("granted without a terminal: %s", out)
	}
	h.tty = true
	h.mustRun("permissions", "grant", "--client", "a", "--path", ruled, "--access", "deny")
	before, _ := os.ReadFile(h.cfg)
	for name, bad := range map[string][]string{
		"zero":       {proj, "read_only", "0s"},
		"negative":   {proj, "read_only", "-1m"},
		"too long":   {proj, "read_only", "25h"},
		"full":       {proj, "full_access", "30m"},
		"custom":     {proj, "custom", "30m", "--operations", "read"},
		"sensitive":  {proj, "read_only", "30m", "--allow-sensitive", ".env"},
		"approval":   {proj, "read_only", "30m", "--require-approval", "delete"},
		"missing":    {filepath.Join(home, "nope"), "read_only", "30m"},
		"home":       {home, "read_only", "30m"},
		"deny rule":  {ruled, "read_only", "30m"},
		"secrets":    {ssh, "read_only", "30m"},
		"own config": {filepath.Dir(h.cfg), "read_only", "30m"},
	} {
		if out, code := grant(bad[0], bad[1], bad[2], bad[3:]...); code == 0 {
			t.Errorf("%s: accepted: %s", name, out)
		}
	}
	h.in = "yes\n"
	if out, code := h.run("permissions", "preset", "documents", "--client", "a", "--path", proj, "--for", "30m"); code == 0 {
		t.Fatalf("a preset ignored --for: %s", out)
	}
	check("read", file, "DENIED")

	out, code := grant(proj, "read_only", "30m")
	if code != 0 || !strings.Contains(out, "for 30m") {
		t.Fatal(out)
	}
	id := regexp.MustCompile(`grt_[0-9a-f]{24}`).FindString(out)
	check("read", file, "ALLOWED")
	check("list", filepath.Join(proj, "sub"), "ALLOWED")
	check("write", file, "DENIED")
	if after, _ := os.ReadFile(h.cfg); string(after) != string(before) {
		t.Fatal("temporary access changed the configuration")
	}
	if out := h.mustRun("permissions", "list"); !strings.Contains(out, id) {
		t.Fatal(out)
	}
	if out := h.mustRun("audit", "list"); !strings.Contains(out, "approved") {
		t.Fatal(out)
	}
	h.mustRun("approvals", "revoke", id)
	check("read", file, "DENIED")

	// A file covers only itself, and access ends when the time is up.
	if out, code := grant(file, "read_write", "3s"); code != 0 {
		t.Fatal(out)
	}
	check("write", file, "ALLOWED")
	check("read", filepath.Join(proj, "b.txt"), "DENIED")
	waitFor(t, func() bool {
		return strings.HasPrefix(h.mustRun("permissions", "check", "--client", "a", "--operation", "read", "--path", file), "DENIED")
	})
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("still allowed after the time was up")
}

func TestGrantForMaxChanges(t *testing.T) {
	h := newHarness(t)
	home := filepath.Join(h.dir, "home")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	h.mustRun("init")
	h.mustRun("clients", "add", "a")
	proj := filepath.Join(home, "proj")
	if err := os.MkdirAll(filepath.Join(proj, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.tty = true
	grant := func(path, access string, more ...string) (string, int) {
		h.in = "yes\n"
		return h.run(append([]string{"permissions", "grant", "--client", "a", "--path", path, "--access", access}, more...)...)
	}
	for name, bad := range map[string][]string{
		"without --for": {"read_write", "--max-changes", "5"},
		"zero":          {"read_write", "--for", "30m", "--max-changes", "0"},
		"negative":      {"read_write", "--for", "30m", "--max-changes", "-1"},
		"too many":      {"read_write", "--for", "30m", "--max-changes", "10001"},
		"read only":     {"read_only", "--for", "30m", "--max-changes", "5"},
	} {
		if out, code := grant(proj, bad[0], bad[1:]...); code == 0 {
			t.Errorf("%s: accepted: %s", name, out)
		}
	}
	out, code := grant(proj, "read_write", "--for", "30m", "--max-changes", "5")
	if code != 0 || !strings.Contains(out, "at most 5 file(s)") {
		t.Fatal(out)
	}
	for _, cmd := range [][]string{{"approvals", "grants"}, {"permissions", "list"}} {
		if out := h.mustRun(cmd...); !strings.Contains(out, "read_write, 5 of 5 changes left") {
			t.Fatalf("%v: %s", cmd, out)
		}
	}
	h.mustRun("approvals", "revoke", "--all")

	// A limit next to access without one would have no effect.
	if out, code := grant(proj, "read_write", "--for", "30m"); code != 0 {
		t.Fatal(out)
	}
	for _, p := range []string{proj, filepath.Join(proj, "sub")} {
		if out, code := grant(p, "read_write", "--for", "30m", "--max-changes", "5"); code == 0 || !strings.Contains(out, "without a change limit") {
			t.Fatalf("%s: %s", p, out)
		}
	}
}
