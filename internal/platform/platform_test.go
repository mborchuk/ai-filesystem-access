package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestClaudeDesktopConfigFileOnEveryOS(t *testing.T) {
	p, err := Get("claude-desktop")
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" {
		dir := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", dir)
		got, err := p.ConfigFile()
		if err != nil {
			t.Fatal(err)
		}
		if want := filepath.Join(dir, "Claude", "claude_desktop_config.json"); got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
		return
	}
	got, err := p.ConfigFile()
	if err != nil {
		t.Fatalf("%s: %v", runtime.GOOS, err)
	}
	if filepath.Base(got) != "claude_desktop_config.json" {
		t.Fatalf("unexpected path %s", got)
	}
}

func TestNewerPlatformsEntries(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for id, want := range map[string]string{"cursor": ".cursor/mcp.json", "gemini-cli": ".gemini/settings.json"} {
		p, err := Get(id)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := p.ConfigFile(); err != nil || got != filepath.Join(home, filepath.FromSlash(want)) {
			t.Fatalf("%s: %s %v", id, got, err)
		}
		b, err := p.Merge([]byte(`{"theme":"x"}`), "/bin/afa", "files", id, false)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Theme      string
			MCPServers map[string]struct {
				Type, Command string
				Args          []string
			}
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		e := doc.MCPServers["files"]
		if doc.Theme != "x" || e.Command != "/bin/afa" || len(e.Args) != 3 || (e.Type == "stdio") != (id == "cursor") {
			t.Fatalf("%s: %s", id, b)
		}
	}
}

func TestVSCodeCommand(t *testing.T) {
	p, err := Get("vscode")
	if err != nil {
		t.Fatal(err)
	}
	cmd := p.Command("/bin/afa", "files", "vscode")
	var e struct {
		Name, Type, Command string
		Args                []string
	}
	if len(cmd) != 3 || cmd[1] != "--add-mcp" || json.Unmarshal([]byte(cmd[2]), &e) != nil {
		t.Fatal(cmd)
	}
	if e.Name != "files" || e.Type != "stdio" || e.Command != "/bin/afa" || len(e.Args) != 3 {
		t.Fatalf("%+v", e)
	}
	if s := p.Snippet("/bin/afa", "files", "vscode"); !strings.Contains(s, `"servers"`) {
		t.Fatal(s)
	}
}

func TestDefaultServerName(t *testing.T) {
	for _, p := range All() {
		want := "files"
		if p.ID == "codex" {
			want = "ai-filesystem"
		}
		if got := p.DefaultServer(); got != want {
			t.Errorf("%s: %q, want %q", p.ID, got, want)
		}
	}
}

func TestWindsurfConfigFile(t *testing.T) {
	home := t.TempDir()
	conf := filepath.Join(home, "conf")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", conf)
	t.Setenv("APPDATA", conf)
	check := func(want string) {
		t.Helper()
		if got, err := windsurfConfig(); err != nil || got != want {
			t.Fatalf("got %s %v, want %s", got, err, want)
		}
	}
	newer := filepath.Join(conf, "devin", "mcp_config.json")
	old := filepath.Join(home, ".codeium", "windsurf", "mcp_config.json")
	check(newer)
	if err := os.MkdirAll(filepath.Dir(old), 0o755); err != nil {
		t.Fatal(err)
	}
	check(old)
	if err := os.MkdirAll(filepath.Dir(newer), 0o755); err != nil {
		t.Fatal(err)
	}
	check(newer)
}
