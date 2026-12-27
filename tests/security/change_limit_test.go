package security

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
	"github.com/mborchuk/ai-filesystem-access/internal/testenv"
)

func limited(t *testing.T, e *testenv.Env, client, path string, exact bool, n int) *approval.Grant {
	t.Helper()
	g, err := e.RT.Grants.Create(approval.Grant{Client: client, Path: e.P(path), Exact: exact, Access: "read_write", MaxChanges: n}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func left(t *testing.T, e *testenv.Env, id string) int {
	t.Helper()
	for _, g := range e.RT.Grants.Active("") {
		if g.ID == id {
			n, _ := g.Left()
			return n
		}
	}
	t.Fatal("grant is gone")
	return 0
}

func present(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestChangeLimitCountsEveryKindOfChange(t *testing.T) {
	e := askEnv(t)
	s, c := e.Svc(), e.C("strict")
	one := e.P("home/docs/one.txt")
	steps := []struct {
		name string
		cost int
		do   func() error
	}{
		{"read", 0, func() error { return askRead(e, "strict", one) }},
		{"write", 1, func() error { return askWrite(e, "strict", one) }},
		{"dry run", 0, func() error {
			_, err := s.EditFile(e.Ctx, c, fsops.EditFileInput{Path: one, DryRun: true, Edits: []fsops.Edit{{OldText: "new", NewText: "x"}}})
			return err
		}},
		{"edit", 1, func() error {
			_, err := s.EditFile(e.Ctx, c, fsops.EditFileInput{Path: one, Edits: []fsops.Edit{{OldText: "new", NewText: "x"}}})
			return err
		}},
		{"create with two parents", 3, func() error {
			_, err := s.CreateFile(e.Ctx, c, fsops.CreateFileInput{Path: e.P("home/docs/a/b/f.txt"), CreateParents: true})
			return err
		}},
		{"write a new file", 1, func() error { return askWrite(e, "strict", e.P("home/docs/a/new.txt")) }},
		{"create a directory", 1, func() error {
			_, err := s.CreateDirectory(e.Ctx, c, fsops.CreateDirectoryInput{Path: e.P("home/docs/d")})
			return err
		}},
		{"copy", 1, func() error {
			_, err := s.CopyFile(e.Ctx, c, fsops.CopyFileInput{Source: one, Destination: e.P("home/docs/d/c.txt")})
			return err
		}},
		{"copy over a file", 1, func() error {
			_, err := s.CopyFile(e.Ctx, c, fsops.CopyFileInput{Source: one, Destination: e.P("home/docs/d/c.txt"), Overwrite: true})
			return err
		}},
		{"rename", 1, func() error {
			_, err := s.RenameFile(e.Ctx, c, fsops.RenameFileInput{Path: e.P("home/docs/two.txt"), NewName: "2.txt"})
			return err
		}},
		{"move a folder of four", 4, func() error {
			_, err := s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: e.P("home/docs/a"), Destination: e.P("home/docs/z")})
			return err
		}},
		{"delete", 1, func() error {
			_, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("home/docs/2.txt")})
			return err
		}},
	}
	g := limited(t, e, "strict", "home/docs", false, 100)
	for _, st := range steps {
		before := left(t, e, g.ID)
		want(t, st.do(), "")
		if got := before - left(t, e, g.ID); got != st.cost {
			t.Errorf("%s: counted %d, want %d", st.name, got, st.cost)
		}
	}
}

func TestChangeLimitStopsAndKeepsReading(t *testing.T) {
	e := askEnv(t)
	g := limited(t, e, "strict", "home/docs", false, 2)
	one, two := e.P("home/docs/one.txt"), e.P("home/docs/two.txt")
	want(t, askWrite(e, "strict", one), "")
	want(t, askWrite(e, "strict", one), "")
	want(t, askWrite(e, "strict", two), "CHANGE_LIMIT_REACHED")
	_, err := e.Svc().Delete(e.Ctx, e.C("strict"), fsops.DeleteInput{Path: two})
	want(t, err, "CHANGE_LIMIT_REACHED")
	if b, _ := os.ReadFile(two); string(b) != "two" {
		t.Fatalf("changed after the limit: %q", b)
	}
	want(t, askRead(e, "strict", two), "")
	out, perr := e.Svc().GetPermissions(e.Ctx, e.C("strict"))
	if perr != nil || len(out.TemporaryAccess) != 1 || out.TemporaryAccess[0].ChangesLeft == nil || *out.TemporaryAccess[0].ChangesLeft != 0 || out.TemporaryAccess[0].MaxChanges != 2 {
		t.Fatalf("%+v %v", out, perr)
	}
	// Another grant adds changes; revoking both ends everything.
	g2 := limited(t, e, "strict", "home/docs", false, 1)
	want(t, askWrite(e, "strict", two), "")
	want(t, askWrite(e, "strict", two), "CHANGE_LIMIT_REACHED")
	for _, id := range []string{g.ID, g2.ID} {
		if err := e.RT.Grants.Revoke(id); err != nil {
			t.Fatal(err)
		}
	}
	want(t, askRead(e, "strict", two), "NO_MATCHING_RULE")
}

func TestChangeLimitRefusesFoldersAsAWhole(t *testing.T) {
	e := askEnv(t)
	for i := range 5 {
		e.File(fmt.Sprintf("home/docs/many/%d.txt", i), "x")
	}
	g := limited(t, e, "strict", "home/docs", false, 5)
	s, c := e.Svc(), e.C("strict")
	_, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("home/docs/many"), Recursive: true})
	want(t, err, "CHANGE_LIMIT_REACHED") // before asking for an approval
	_, err = s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: e.P("home/docs/many"), Destination: e.P("home/docs/m2")})
	want(t, err, "CHANGE_LIMIT_REACHED")
	_, err = s.CreateFile(e.Ctx, c, fsops.CreateFileInput{Path: e.P("home/docs/1/2/3/4/5/f.txt"), CreateParents: true})
	want(t, err, "CHANGE_LIMIT_REACHED")
	if f, _ := filepath.Glob(e.P("home/docs/many/*.txt")); len(f) != 5 || present(e.P("home/docs/1")) {
		t.Fatal("a refused request changed something")
	}
	if n := left(t, e, g.ID); n != 5 {
		t.Fatalf("refused requests used up changes: %d left", n)
	}
	if n := len(pending(e)); n != 0 {
		t.Fatalf("%d approvals asked for", n)
	}
}

func TestChangeLimitCannotBeAvoided(t *testing.T) {
	e := askEnv(t)
	// Moving between two grants counts against both.
	e.File("home/other/x.txt", "x")
	a, b := limited(t, e, "strict", "home/docs", false, 5), limited(t, e, "strict", "home/other", false, 1)
	s, c := e.Svc(), e.C("strict")
	_, err := s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: e.P("home/docs/one.txt"), Destination: e.P("home/other/one.txt")})
	want(t, err, "")
	if left(t, e, a.ID) != 4 || left(t, e, b.ID) != 0 {
		t.Fatalf("%d and %d left", left(t, e, a.ID), left(t, e, b.ID))
	}
	_, err = s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: e.P("home/docs/two.txt"), Destination: e.P("home/other/two.txt")})
	want(t, err, "CHANGE_LIMIT_REACHED")

	// The client cannot reach the count.
	want(t, askWrite(e, "a", filepath.Join(e.Loc.StateDir, "grants", a.ID+".changes")), "HARD_BOUNDARY")

	// With ask mode, a further change is the user's decision.
	limited(t, e, "a", "home/docs", false, 1)
	want(t, askWrite(e, "a", e.P("home/docs/two.txt")), "")
	ask := askWrite(e, "a", e.P("home/docs/two.txt"))
	allow(t, e, ask, true)
	want(t, askWrite(e, "a", e.P("home/docs/two.txt")), "")
	want(t, askWrite(e, "a", e.P("home/docs/two.txt")), "APPROVAL_REQUIRED")
}

func TestChangeLimitHoldsForParallelRequests(t *testing.T) {
	e := askEnv(t)
	limited(t, e, "strict", "home/docs", false, 10)
	var wg sync.WaitGroup
	var ok atomic.Int64
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if askWrite(e, "strict", e.P(fmt.Sprintf("home/docs/p%d.txt", i))) == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	made, _ := filepath.Glob(e.P("home/docs/p*.txt"))
	if n := ok.Load(); n == 0 || n > 10 || len(made) != int(n) {
		t.Fatalf("%d allowed, %d files, limit 10", n, len(made))
	}
}
