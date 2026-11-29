package fsops_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
	"github.com/mborchuk/ai-filesystem-access/internal/testenv"
)

const cfg = `version: 1
defaults: {access: deny}
security: {symlinks: deny}
approvals: {required_for: []}
clients:
  a:
    enabled: true
    directories:
      - {path: "{{ROOT}}/work", access: read_write}
      - {path: "{{ROOT}}/work/private", access: deny}
`

// swapToSymlink replaces path with a symlink to target the first time the
// hook fires, simulating an attacker racing between check and use.
func swapToSymlink(t *testing.T, path, target string) func() {
	fired := false
	fsops.SetTestHook(func(p string) {
		if fired {
			return
		}
		fired = true
		if err := os.Remove(path); err != nil {
			t.Errorf("swap remove: %v", err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Errorf("swap symlink: %v", err)
		}
	})
	return func() { fsops.SetTestHook(nil) }
}

func TestTOCTOUReadSymlinkSwap(t *testing.T) {
	e := testenv.New(t, cfg)
	e.File("work/f.txt", "benign")
	e.File("work/private/secret.txt", "SECRET")
	e.File("outside/secret.txt", "SECRET")
	for _, target := range []string{e.P("outside/secret.txt"), "private/secret.txt"} {
		e.File("work/f.txt", "benign")
		_ = os.Remove(e.P("work/f.txt"))
		e.File("work/f.txt", "benign")
		restore := swapToSymlink(t, e.P("work/f.txt"), target)
		out, err := e.Svc().ReadFile(e.Ctx, e.C("a"), fsops.ReadFileInput{Path: e.P("work/f.txt")})
		restore()
		if err == nil {
			t.Fatalf("race to %s: read succeeded: %q", target, out.Content)
		}
		if strings.Contains(err.Error(), "SECRET") {
			t.Fatal("error leaked content")
		}
		t.Logf("race to %s rejected with %s", target, testenv.Code(err))
	}
}

func TestTOCTOUDirectorySwapDuringRead(t *testing.T) {
	e := testenv.New(t, cfg)
	e.File("work/d/f.txt", "benign")
	e.File("outside/f.txt", "SECRET")
	// Replace the parent directory with a symlink to outside after authorization.
	fired := false
	fsops.SetTestHook(func(string) {
		if fired {
			return
		}
		fired = true
		_ = os.RemoveAll(e.P("work/d"))
		_ = os.Symlink(e.P("outside"), e.P("work/d"))
	})
	defer fsops.SetTestHook(nil)
	out, err := e.Svc().ReadFile(e.Ctx, e.C("a"), fsops.ReadFileInput{Path: e.P("work/d/f.txt")})
	if err == nil {
		t.Fatalf("read succeeded: %q", out.Content)
	}
}

func TestTOCTOUWriteDetectsReplacement(t *testing.T) {
	e := testenv.New(t, cfg)
	e.File("work/f.txt", "original")
	fired := false
	fsops.SetTestHook(func(string) {
		if fired {
			return
		}
		fired = true
		// Concurrent writer replaces the file just before our rename.
		_ = os.WriteFile(filepath.Join(e.P("work"), "f.txt.tmp"), []byte("theirs"), 0o644)
		_ = os.Rename(filepath.Join(e.P("work"), "f.txt.tmp"), e.P("work/f.txt"))
	})
	defer fsops.SetTestHook(nil)
	_, err := e.Svc().WriteFile(e.Ctx, e.C("a"), fsops.WriteFileInput{Path: e.P("work/f.txt"), Content: "mine"})
	if testenv.Code(err) != "CONCURRENT_MODIFICATION" {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(e.P("work/f.txt")); string(b) != "theirs" {
		t.Fatalf("concurrent write lost: %q", b)
	}
	// No temp files left behind.
	ents, _ := os.ReadDir(e.P("work"))
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), ".ai-filesystem-access-") {
			t.Fatalf("leftover temp file %s", en.Name())
		}
	}
}

func TestTOCTOURecursiveDeleteSwap(t *testing.T) {
	e := testenv.New(t, cfg)
	e.File("work/tree/a.txt", "a")
	e.File("outside/keep.txt", "keep")
	fired := false
	fsops.SetTestHook(func(string) {
		if fired {
			return
		}
		fired = true
		// Swap a file in the enumerated tree for a symlink to outside.
		_ = os.Remove(e.P("work/tree/a.txt"))
		_ = os.Symlink(e.P("outside/keep.txt"), e.P("work/tree/a.txt"))
	})
	defer fsops.SetTestHook(nil)
	_, err := e.Svc().Delete(e.Ctx, e.C("a"), fsops.DeleteInput{Path: e.P("work/tree"), Recursive: true})
	if testenv.Code(err) != "CONCURRENT_MODIFICATION" {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(e.P("outside/keep.txt")); err != nil {
		t.Fatal("outside file deleted")
	}
}
