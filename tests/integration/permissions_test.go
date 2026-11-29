package integration

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
	"github.com/mborchuk/ai-filesystem-access/internal/testenv"
)

func setup(t *testing.T) *testenv.Env {
	e := testenv.New(t, testenv.Standard)
	e.File("work/a.txt", "hello\nworld\n")
	e.File("work/docs/guide.md", "# guide\n")
	e.File("work/private/secret.txt", "TOP SECRET")
	e.File("work/sub/b.txt", "bee")
	e.File("other/o.txt", "other")
	e.File("outside/x.txt", "outside")
	return e
}

func TestReadOnlyProfile(t *testing.T) {
	e := setup(t)
	s, c := e.Svc(), e.C("ro")
	if _, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: e.P("work/a.txt")}); err != nil {
		t.Fatalf("read: %v", err)
	}
	if _, err := s.ListDirectory(e.Ctx, c, fsops.ListDirectoryInput{Path: e.P("work")}); err != nil {
		t.Fatalf("list: %v", err)
	}
	if _, err := s.SearchFiles(e.Ctx, c, fsops.SearchFilesInput{Path: e.P("work"), Pattern: "*.txt"}); err != nil {
		t.Fatalf("search: %v", err)
	}
	if _, err := s.GetFileInfo(e.Ctx, c, fsops.GetFileInfoInput{Path: e.P("work/a.txt")}); err != nil {
		t.Fatalf("metadata: %v", err)
	}
	denied := map[string]error{}
	_, denied["create"] = s.CreateFile(e.Ctx, c, fsops.CreateFileInput{Path: e.P("work/new.txt"), Content: "x"})
	_, denied["write"] = s.WriteFile(e.Ctx, c, fsops.WriteFileInput{Path: e.P("work/a.txt"), Content: "x"})
	_, denied["edit"] = s.EditFile(e.Ctx, c, fsops.EditFileInput{Path: e.P("work/a.txt"), Edits: []fsops.Edit{{OldText: "hello", NewText: "bye"}}})
	_, denied["mkdir"] = s.CreateDirectory(e.Ctx, c, fsops.CreateDirectoryInput{Path: e.P("work/d")})
	_, denied["copy"] = s.CopyFile(e.Ctx, c, fsops.CopyFileInput{Source: e.P("work/a.txt"), Destination: e.P("work/a2.txt")})
	_, denied["move"] = s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: e.P("work/a.txt"), Destination: e.P("work/a3.txt")})
	_, denied["rename"] = s.RenameFile(e.Ctx, c, fsops.RenameFileInput{Path: e.P("work/a.txt"), NewName: "z.txt"})
	_, denied["delete"] = s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work/a.txt")})
	for k, err := range denied {
		if testenv.Code(err) != "OPERATION_NOT_PERMITTED" {
			t.Errorf("%s: want OPERATION_NOT_PERMITTED, got %v", k, err)
		}
	}
	if b, _ := os.ReadFile(e.P("work/a.txt")); string(b) != "hello\nworld\n" {
		t.Fatal("file modified by read-only client")
	}
}

func TestReadWriteNoDelete(t *testing.T) {
	e := setup(t)
	s, c := e.Svc(), e.C("nodelete")
	if _, err := s.CreateFile(e.Ctx, c, fsops.CreateFileInput{Path: e.P("work/n.txt"), Content: "n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EditFile(e.Ctx, c, fsops.EditFileInput{Path: e.P("work/n.txt"), Edits: []fsops.Edit{{OldText: "n", NewText: "m"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CopyFile(e.Ctx, c, fsops.CopyFileInput{Source: e.P("work/n.txt"), Destination: e.P("work/n2.txt")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RenameFile(e.Ctx, c, fsops.RenameFileInput{Path: e.P("work/n2.txt"), NewName: "n3.txt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work/n.txt")}); testenv.Code(err) != "OPERATION_NOT_PERMITTED" {
		t.Fatalf("delete: %v", err)
	}
	if _, err := s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: e.P("work/n.txt"), Destination: e.P("work/sub/n.txt")}); testenv.Code(err) != "OPERATION_NOT_PERMITTED" {
		t.Fatalf("move: %v", err)
	}
	// Overwrite via copy is a write (allowed), but never silent.
	if _, err := s.CopyFile(e.Ctx, c, fsops.CopyFileInput{Source: e.P("work/a.txt"), Destination: e.P("work/n.txt")}); testenv.Code(err) != "ALREADY_EXISTS" {
		t.Fatalf("copy without overwrite: %v", err)
	}
}

func TestReadWriteWithDelete(t *testing.T) {
	e := setup(t)
	s, c := e.Svc(), e.C("rw")
	if _, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work/sub/b.txt")}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.P("work/sub/b.txt")); !os.IsNotExist(err) {
		t.Fatal("not deleted")
	}
	if _, err := s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: e.P("work/a.txt"), Destination: e.P("work/sub/a.txt")}); err != nil {
		t.Fatal(err)
	}
	// Non-recursive delete of a non-empty dir fails.
	e.File("work/full/f.txt", "f")
	if _, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work/full")}); testenv.Code(err) != "DIRECTORY_NOT_EMPTY" {
		t.Fatalf("got %v", err)
	}
}

func TestCustomOperations(t *testing.T) {
	e := setup(t)
	s, c := e.Svc(), e.C("custom")
	if _, err := s.CreateFile(e.Ctx, c, fsops.CreateFileInput{Path: e.P("work/c.txt"), Content: "c"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: e.P("work/c.txt")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.WriteFile(e.Ctx, c, fsops.WriteFileInput{Path: e.P("work/c.txt"), Content: "d"}); testenv.Code(err) != "OPERATION_NOT_PERMITTED" {
		t.Fatalf("write: %v", err)
	}
	if _, err := s.SearchFiles(e.Ctx, c, fsops.SearchFilesInput{Path: e.P("work"), Pattern: "*"}); testenv.Code(err) != "OPERATION_NOT_PERMITTED" {
		t.Fatalf("search: %v", err)
	}
}

func TestDefaultDenyAndClientIsolation(t *testing.T) {
	e := setup(t)
	s := e.Svc()
	// No rule for outside.
	if _, err := s.ReadFile(e.Ctx, e.C("rw"), fsops.ReadFileInput{Path: e.P("outside/x.txt")}); testenv.Code(err) != "NO_MATCHING_RULE" {
		t.Fatalf("got %v", err)
	}
	// rw's directory is not available to "other" and vice versa.
	if _, err := s.ReadFile(e.Ctx, e.C("other"), fsops.ReadFileInput{Path: e.P("work/a.txt")}); testenv.Code(err) != "NO_MATCHING_RULE" {
		t.Fatalf("got %v", err)
	}
	if _, err := s.ReadFile(e.Ctx, e.C("rw"), fsops.ReadFileInput{Path: e.P("other/o.txt")}); testenv.Code(err) != "NO_MATCHING_RULE" {
		t.Fatalf("got %v", err)
	}
	if _, err := s.ReadFile(e.Ctx, e.C("disabled"), fsops.ReadFileInput{Path: e.P("work/a.txt")}); testenv.Code(err) != "CLIENT_DISABLED" {
		t.Fatalf("got %v", err)
	}
	if _, err := s.ReadFile(e.Ctx, e.C("nobody"), fsops.ReadFileInput{Path: e.P("work/a.txt")}); testenv.Code(err) != "CLIENT_UNKNOWN" {
		t.Fatalf("got %v", err)
	}
	// get_permissions only shows the caller's own rules.
	p, err := s.GetPermissions(e.Ctx, e.C("other"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) != 1 || !strings.HasSuffix(p.Rules[0].Path, "/other") {
		t.Fatalf("unexpected rules: %+v", p.Rules)
	}
}

func TestNestedRules(t *testing.T) {
	e := setup(t)
	s, c := e.Svc(), e.C("rw")
	// Deeper read_only rule restricts writes.
	if _, err := s.WriteFile(e.Ctx, c, fsops.WriteFileInput{Path: e.P("work/docs/guide.md"), Content: "x"}); testenv.Code(err) != "OPERATION_NOT_PERMITTED" {
		t.Fatalf("got %v", err)
	}
	if _, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: e.P("work/docs/guide.md")}); err != nil {
		t.Fatal(err)
	}
	// Deny inside read_write wins.
	if _, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: e.P("work/private/secret.txt")}); testenv.Code(err) != "DENIED_BY_RULE" {
		t.Fatalf("got %v", err)
	}
	// Denied entries appear restricted in listings.
	l, err := s.ListDirectory(e.Ctx, c, fsops.ListDirectoryInput{Path: e.P("work")})
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range l.Entries {
		if en.Name == "private" && !en.Restricted {
			t.Fatal("private dir not marked restricted")
		}
	}
	// Search never descends into denied directories.
	r, err := s.SearchFiles(e.Ctx, c, fsops.SearchFilesInput{Path: e.P("work"), Pattern: "*.txt"})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range r.Matches {
		if strings.Contains(m.Path, "work/private") {
			t.Fatalf("search leaked %s", m.Path)
		}
	}
	cr, err := s.SearchContent(e.Ctx, c, fsops.SearchContentInput{Path: e.P("work"), Query: "SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cr.Matches) != 0 {
		t.Fatalf("content search leaked: %+v", cr.Matches)
	}
}

func TestDenyCannotBeOverriddenByDeeperAllow(t *testing.T) {
	e := testenv.New(t, `version: 1
defaults: {access: deny}
clients:
  c:
    enabled: true
    directories:
      - {path: "{{ROOT}}/w", access: read_write}
      - {path: "{{ROOT}}/w/x", access: deny}
      - {path: "{{ROOT}}/w/x/y", access: read_write}
`)
	e.File("w/x/y/f.txt", "f")
	if _, err := e.Svc().ReadFile(e.Ctx, e.C("c"), fsops.ReadFileInput{Path: e.P("w/x/y/f.txt")}); testenv.Code(err) != "DENIED_BY_RULE" {
		t.Fatalf("got %v", err)
	}
}

func TestPermissionChangesApplyToActiveSession(t *testing.T) {
	e := setup(t)
	s, c := e.Svc(), e.C("ro")
	if _, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: e.P("work/a.txt")}); err != nil {
		t.Fatal(err)
	}
	// Revoke by rewriting the configuration: next request is denied.
	e.WriteConfig(strings.Replace(testenv.Standard, `  ro:
    enabled: true
    directories:
      - {path: "{{ROOT}}/work", access: read_only}`, `  ro:
    enabled: true
    directories: []`, 1))
	if _, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: e.P("work/a.txt")}); testenv.Code(err) != "NO_MATCHING_RULE" {
		t.Fatalf("after revoke: %v", err)
	}
	// An invalid configuration fails closed.
	e.WriteConfig("version: 1\nclients: {bogus_field: true\n")
	if _, err := s.ReadFile(e.Ctx, e.C("rw"), fsops.ReadFileInput{Path: e.P("work/a.txt")}); testenv.Code(err) != "CONFIG_INVALID" {
		t.Fatalf("invalid config: %v", err)
	}
}

func TestInsecureConfigPermissionsFailClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ownership/ACL checks are not implemented on Windows (SECURITY.md, known limitations)")
	}
	e := setup(t)
	if err := os.Chmod(e.Loc.ConfigFile, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Svc().ReadFile(e.Ctx, e.C("rw"), fsops.ReadFileInput{Path: e.P("work/a.txt")}); testenv.Code(err) != "CONFIG_INVALID" {
		t.Fatalf("got %v", err)
	}
}

func TestRelativePathsUseBaseDirectory(t *testing.T) {
	e := setup(t)
	r, err := e.Svc().ReadFile(e.Ctx, e.C("rw"), fsops.ReadFileInput{Path: "sub/b.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Content != "bee" {
		t.Fatalf("content %q", r.Content)
	}
}
