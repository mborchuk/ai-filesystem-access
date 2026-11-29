package pathsec

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateWindows(t *testing.T) {
	bad := []string{
		`\\server\share\file`, `\\?\C:\x`, `\\.\PhysicalDrive0`, `//server/share`, `\rooted`, `C:relative`,
		`C:\dir\file.txt:stream`, `C:\dir\.env.`, `C:\dir\name `, `C:\dir\CON`, `C:\dir\nul.txt`, `C:\dir\COM1.log`,
		`C:\PROGRA~1\x`, `C:\dir\CREDEN~2.JSO`, `C:\dir\a*b`, `1:\x`,
	}
	for _, p := range bad {
		if err := Validate(p, Options{GOOS: "windows"}); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
	good := []string{`C:\Users\me\Work\file.txt`, `C:/Users/me/a~b.txt`, `D:\data\.env.example`, `relative\path`}
	for _, p := range good {
		if err := Validate(p, Options{GOOS: "windows"}); err != nil {
			t.Errorf("%q rejected: %v", p, err)
		}
	}
}

func TestValidateGeneric(t *testing.T) {
	for _, p := range []string{"", "/a\x00b", "/a\x1bb", "/a\u202eb", "\xff\xfe"} {
		if err := Validate(p, Options{GOOS: "linux"}); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
	if err := Validate("/ok/ünïcode/文件", Options{GOOS: "linux"}); err != nil {
		t.Error(err)
	}
}

func mk(t *testing.T) string {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestResolvePhysicalDotDot(t *testing.T) {
	d := mk(t)
	os.MkdirAll(filepath.Join(d, "a", "b"), 0o755)
	os.MkdirAll(filepath.Join(d, "x"), 0o755)
	// a/link -> ../x ; "a/link/.." must be d (physical parent of x), not a.
	if err := os.Symlink("../x", filepath.Join(d, "a", "link")); err != nil {
		t.Skip(err)
	}
	r, err := Resolve(d+"/a/link/..", Options{}) // not filepath.Join: it would clean lexically
	if err != nil {
		t.Fatal(err)
	}
	if r.Path() != d {
		t.Fatalf("got %s want %s", r.Path(), d)
	}
	if len(r.Hops) != 1 {
		t.Fatalf("hops %d", len(r.Hops))
	}
}

func TestResolveLoopAndMissing(t *testing.T) {
	d := mk(t)
	os.Symlink("l2", filepath.Join(d, "l1"))
	os.Symlink("l1", filepath.Join(d, "l2"))
	if _, err := Resolve(filepath.Join(d, "l1"), Options{}); err == nil {
		t.Fatal("loop accepted")
	}
	r, err := Resolve(filepath.Join(d, "missing", "deeper", "f.txt"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Exists() || r.ParentExists() {
		t.Fatal("should not exist")
	}
	os.WriteFile(filepath.Join(d, "file"), nil, 0o644)
	if _, err := Resolve(filepath.Join(d, "file", "x"), Options{}); err == nil {
		t.Fatal("traversed through a file")
	}
}

func TestResolveNoFollowFinal(t *testing.T) {
	d := mk(t)
	os.WriteFile(filepath.Join(d, "t"), nil, 0o644)
	os.Symlink("t", filepath.Join(d, "l"))
	r, err := Resolve(filepath.Join(d, "l"), Options{NoFollowFinal: true})
	if err != nil {
		t.Fatal(err)
	}
	if !r.FinalIsLink || r.Name() != "l" || len(r.Hops) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestRelativeRequiresBase(t *testing.T) {
	if _, err := Resolve("a/b", Options{}); err == nil {
		t.Fatal("relative accepted without base")
	}
	d := mk(t)
	r, err := Resolve("x/../y", Options{Base: d})
	if err != nil || r.Path() != filepath.Join(d, "y") {
		t.Fatalf("%v %v", r, err)
	}
}

func TestContainsIsComponentWise(t *testing.T) {
	d := mk(t)
	os.MkdirAll(filepath.Join(d, "work"), 0o755)
	os.MkdirAll(filepath.Join(d, "work-evil"), 0o755)
	a, _ := Resolve(filepath.Join(d, "work"), Options{})
	b, _ := Resolve(filepath.Join(d, "work-evil", "f"), Options{})
	if _, ok := Contains(a.Comps, b.Comps, true); ok {
		t.Fatal("prefix confusion")
	}
	c, _ := Resolve(filepath.Join(d, "work", "f"), Options{})
	if _, ok := Contains(a.Comps, c.Comps, false); !ok {
		t.Fatal("child not contained")
	}
}

func TestShortNameDetection(t *testing.T) {
	for s, want := range map[string]bool{"PROGRA~1": true, "ABC~12.TXT": true, "a~b": false, "~1": false, "x~": false, "file~1x": false} {
		if looksLikeShortName(s) != want {
			t.Errorf("%s: want %v", s, want)
		}
	}
}
