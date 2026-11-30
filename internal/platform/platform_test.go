package platform

import (
	"path/filepath"
	"runtime"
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
