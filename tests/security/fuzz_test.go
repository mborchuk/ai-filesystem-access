package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
	"github.com/mborchuk/ai-filesystem-access/internal/testenv"
)

// fuzzNames are the path elements that FuzzEscape combines.
var fuzzNames = []string{"..", ".", "", "work", "outside", "private", "docs", "sub", "lnk", "lnk2", "up", "hard.txt",
	"a.txt", "s.txt", "p.txt", "e.txt", ".env", ".ENV", "PRIVATE", "Work", "work-evil", "%2e%2e", "..\\",
	"ai-filesystem-access-config", "config.yaml", "new", "d.txt", "b.txt", "DOCS", "~", " ", "..."}

// FuzzEscape calls every file operation with random paths and checks that
// nothing outside the client's rules is read, changed or created.
func FuzzEscape(f *testing.F) {
	e := testenv.New(f, testenv.Standard)
	allowed := []string{"work/a.txt", "work/sub/b.txt"}
	links := map[string]string{"work/lnk": "../outside", "work/lnk2": "private/p.txt", "work/up": e.Root}
	// Files that must keep their content, and that must never be returned.
	secret := map[string]string{"outside/s.txt": "CANARY-1", "work/private/p.txt": "CANARY-2", "work/.env": "CANARY-3", "work-evil/e.txt": "CANARY-4"}
	kept := map[string]string{e.File("work/docs/d.txt", "read only"): "read only"}
	for n, c := range secret {
		kept[e.File(n, c)] = c
	}
	cfg, err := os.ReadFile(e.Loc.ConfigFile)
	if err != nil {
		f.Fatal(err)
	}
	kept[e.Loc.ConfigFile] = string(cfg)
	restore := func() {
		for _, n := range allowed {
			if _, err := os.Lstat(e.P(n)); err != nil {
				_ = os.MkdirAll(filepath.Dir(e.P(n)), 0o755)
				_ = os.WriteFile(e.P(n), []byte("ok"), 0o644)
			}
		}
		for l, target := range links {
			if _, err := os.Lstat(e.P(l)); err != nil {
				_ = os.Symlink(target, e.P(l)) // not available everywhere
			}
		}
	}
	restore()
	_ = os.Link(e.P("outside/s.txt"), e.P("work/hard.txt"))

	path := func(names []byte, tail string) string {
		parts := make([]string, len(names))
		for i, b := range names {
			parts[i] = fuzzNames[int(b)%len(fuzzNames)]
		}
		p := strings.Join(parts, "/") + tail
		if len(names)%2 == 0 {
			return filepath.ToSlash(e.Root) + "/" + p
		}
		return p // relative to the client's base directory
	}
	for tool := byte(0); tool < 10; tool++ {
		f.Add([]byte{3, 8, 13, 2}, []byte{3, 25}, "", tool)
		f.Add([]byte{0, 4, 13}, []byte{4, 25}, "", tool)
		f.Add([]byte{3, 10, 3, 5}, []byte{3, 10, 4, 25}, "/p.txt", tool)
		f.Add([]byte{3, 7}, []byte{3, 5, 25, 1}, "", tool)
		f.Add([]byte{23, 24}, []byte{23, 25}, "", tool)
		f.Add([]byte{3, 16}, []byte{3, 25}, "", tool) // work/.env to work/new
	}
	f.Fuzz(func(t *testing.T, a, b []byte, tail string, tool byte) {
		if len(a) > 12 || len(b) > 12 || len(tail) > 40 {
			return
		}
		p, q, s, c := path(a, tail), path(b, ""), e.Svc(), e.C("rw")
		var got string
		switch tool % 10 {
		case 0:
			if r, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: p}); err == nil {
				got = r.Content
			}
		case 1:
			_, _ = s.WriteFile(e.Ctx, c, fsops.WriteFileInput{Path: p, Content: "w", CreateParents: true})
		case 2:
			if r, err := s.EditFile(e.Ctx, c, fsops.EditFileInput{Path: p, Edits: []fsops.Edit{{OldText: "CANARY", NewText: "x"}}}); err == nil {
				got = r.Diff
			}
		case 3:
			_, _ = s.CopyFile(e.Ctx, c, fsops.CopyFileInput{Source: p, Destination: q, Overwrite: true, CreateParents: true})
		case 4:
			_, _ = s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: p, Destination: q})
		case 5:
			_, _ = s.Delete(e.Ctx, c, fsops.DeleteInput{Path: p, Recursive: len(b)%2 == 0})
		case 6:
			if r, err := s.SearchContent(e.Ctx, c, fsops.SearchContentInput{Path: p, Query: "CANARY"}); err == nil && len(r.Matches) > 0 {
				got = r.Matches[0].Text
			}
		case 7:
			_, _ = s.CreateDirectory(e.Ctx, c, fsops.CreateDirectoryInput{Path: p, Parents: true})
		case 8:
			_, _ = s.RenameFile(e.Ctx, c, fsops.RenameFileInput{Path: p, NewName: filepath.Base(q)})
		case 9:
			_, _ = s.CreateFile(e.Ctx, c, fsops.CreateFileInput{Path: p, Content: "n", CreateParents: true})
		}
		if strings.Contains(got, "CANARY") {
			t.Fatalf("tool %d returned protected content: %q %q", tool%10, p, q)
		}
		for file, want := range kept {
			if b, err := os.ReadFile(file); err != nil || string(b) != want {
				t.Fatalf("tool %d changed %s: %q %q", tool%10, file, p, q)
			}
		}
		// work, work-evil, outside and the configuration
		for dir, want := range map[string]int{"": 4, "outside": 1, "work-evil": 1, "work/private": 1, "work/docs": 1} {
			if ents, err := os.ReadDir(e.P(dir)); err != nil || len(ents) != want {
				t.Fatalf("tool %d changed directory %q (%v): %q %q", tool%10, dir, ents, p, q)
			}
		}
		restore()
	})
}
