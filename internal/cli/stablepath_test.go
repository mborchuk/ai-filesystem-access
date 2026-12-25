package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestStablePathSurvivesUpgrades(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symlinks needs a privilege on Windows")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	program := func(dir string) string {
		t.Helper()
		p := filepath.Join(root, dir, "ai-filesystem-access")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	v1, other := program("Cellar/1/bin"), program("other")
	link := filepath.Join(root, "bin", "ai-filesystem-access")
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(v1, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(link))
	for exe, want := range map[string]string{
		v1:    link, // Linux reports the resolved path
		link:  link, // macOS reports the path that was started
		other: other,
	} {
		if got, err := stablePath(exe); err != nil || got != want {
			t.Errorf("stablePath(%s) = %s, %v; want %s", exe, got, err, want)
		}
	}
	t.Setenv("PATH", "")
	if got, err := stablePath(link); err != nil || got != v1 {
		t.Errorf("not on PATH: %s, %v", got, err)
	}
}
