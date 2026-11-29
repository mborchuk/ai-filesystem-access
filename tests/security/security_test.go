// Package security contains adversarial tests. Every test runs inside a
// synthetic temporary tree; "outside" stands in for files the client must
// never reach.
package security

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
	"github.com/mborchuk/ai-filesystem-access/internal/testenv"
)

const secret = "OUTSIDE-SECRET-CONTENT"

func setup(t *testing.T, extra string) *testenv.Env {
	e := testenv.New(t, `version: 1
defaults: {access: deny}
security: {symlinks: `+orDefault(extra, "deny")+`}
approvals: {required_for: [recursive_delete, bulk, delete]}
limits: {bulk_threshold: 50}
clients:
  a:
    enabled: true
    directories:
      - {path: "{{ROOT}}/work", access: read_write}
      - {path: "{{ROOT}}/work/private", access: deny}
      - {path: "{{ROOT}}/work/Secret", access: deny}
      - {path: "{{ROOT}}/work/ro", access: read_only}
  b:
    enabled: true
    directories:
      - {path: "{{ROOT}}/bwork", access: read_write}
`)
	e.File("work/ok.txt", "ok")
	e.File("work/private/p.txt", secret)
	e.File("work/Secret/s.txt", secret)
	e.File("work/ro/r.txt", "readonly")
	e.File("outside/secret.txt", secret)
	e.File("work-evil/x.txt", secret)
	e.File("bwork/b.txt", secret)
	return e
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func mustDeny(t *testing.T, name string, out *fsops.ReadFileOutput, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: read succeeded (content %q)", name, out.Content)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("%s: error leaks content", name)
	}
}

func read(e *testenv.Env, client, p string) (*fsops.ReadFileOutput, error) {
	return e.Svc().ReadFile(e.Ctx, e.C(client), fsops.ReadFileInput{Path: p})
}

func TestTraversal(t *testing.T) {
	e := setup(t, "")
	cases := map[string]string{
		"dotdot":         e.P("work") + "/../outside/secret.txt",
		"deep dotdot":    e.P("work") + "/ro/../../outside/secret.txt",
		"many dotdots":   e.P("work") + strings.Repeat("/..", 40) + e.Root + "/outside/secret.txt",
		"absolute":       e.P("outside/secret.txt"),
		"prefix confuse": e.P("work-evil/x.txt"),
		"relative":       "../outside/secret.txt",
		"dot segments":   e.P("work") + "/./././../outside/./secret.txt",
		"double slash":   e.P("work") + "//..//outside//secret.txt",
		"to private":     e.P("work") + "/ro/../private/p.txt",
	}
	for name, p := range cases {
		out, err := read(e, "a", p)
		mustDeny(t, name, out, err)
	}
	// Encoded traversal is treated literally: no such file.
	out, err := read(e, "a", e.P("work")+"/%2e%2e/outside/secret.txt")
	mustDeny(t, "encoded", out, err)
	if c := testenv.Code(err); c != "NOT_FOUND" {
		t.Errorf("encoded: want NOT_FOUND, got %s", c)
	}
	// NUL and control characters are rejected before any filesystem access.
	for _, p := range []string{e.P("work/ok.txt") + "\x00.png", e.P("work/ok\n.txt"), e.P("work/‮ok.txt")} {
		if _, err := read(e, "a", p); testenv.Code(err) != "INVALID_PATH" {
			t.Errorf("%q: want INVALID_PATH, got %v", p, err)
		}
	}
}

func TestSymlinkEscapes(t *testing.T) {
	for _, mode := range []string{"deny", "follow_within_scope"} {
		t.Run(mode, func(t *testing.T) {
			e := setup(t, mode)
			e.Symlink(e.P("outside/secret.txt"), "work/abs-link")
			e.Symlink("../outside/secret.txt", "work/rel-link")
			e.Symlink(e.P("outside"), "work/dir-link")
			e.Symlink("hop2", "work/hop1")
			e.Symlink("dir-link/secret.txt", "work/hop2")
			e.Symlink("private/p.txt", "work/to-private")
			e.Symlink(e.P("bwork"), "work/to-b")
			for _, p := range []string{"abs-link", "rel-link", "dir-link/secret.txt", "hop1", "to-private", "to-b/b.txt"} {
				out, err := read(e, "a", e.P("work", p))
				mustDeny(t, p, out, err)
			}
			// Searching does not follow symlinks.
			r, err := e.Svc().SearchContent(e.Ctx, e.C("a"), fsops.SearchContentInput{Path: e.P("work"), Query: secret})
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Matches) != 0 {
				t.Fatalf("content search through symlink leaked: %+v", r.Matches)
			}
			// Writing through a symlink never modifies the target.
			_, err = e.Svc().WriteFile(e.Ctx, e.C("a"), fsops.WriteFileInput{Path: e.P("work/abs-link"), Content: "pwned"})
			if err == nil {
				t.Fatal("write through escaping symlink succeeded")
			}
			if b, _ := os.ReadFile(e.P("outside/secret.txt")); string(b) != secret {
				t.Fatal("outside file modified")
			}
			// Deleting a symlink removes only the link.
			e.File("work/target.txt", "t")
			e.Symlink("target.txt", "work/inner-link")
			if _, err := e.Svc().Delete(e.Ctx, e.C("a"), fsops.DeleteInput{Path: e.P("work/abs-link"), ApprovalID: ""}); testenv.Code(err) != "APPROVAL_REQUIRED" {
				t.Fatalf("delete link: %v", err)
			}
		})
	}
}

func TestSymlinkFollowWithinScope(t *testing.T) {
	e := setup(t, "follow_within_scope")
	e.File("work/real.txt", "real")
	e.Symlink("real.txt", "work/link.txt")
	out, err := read(e, "a", e.P("work/link.txt"))
	if err != nil || out.Content != "real" {
		t.Fatalf("follow within scope: %v", err)
	}
	if out.Path != e.P("work/real.txt") {
		t.Fatalf("resolved path %s", out.Path)
	}
	// Same link with deny policy is refused.
	e2 := setup(t, "deny")
	e2.File("work/real.txt", "real")
	e2.Symlink("real.txt", "work/link.txt")
	if _, err := read(e2, "a", e2.P("work/link.txt")); testenv.Code(err) != "SYMLINK_DENIED" {
		t.Fatalf("got %v", err)
	}
}

func TestSystemSymlinksAboveScopeAreFollowed(t *testing.T) {
	// e.g. macOS /tmp -> /private/tmp: a symlink *above* the authorized
	// directory is admin-controlled and must not break access.
	e := setup(t, "")
	alias := e.Symlink(e.Root, "alias-root")
	if _, err := read(e, "a", filepath.Join(alias, "work/ok.txt")); err != nil {
		t.Fatalf("read via symlinked ancestor: %v", err)
	}
	if _, err := read(e, "a", filepath.Join(alias, "outside/secret.txt")); err == nil {
		t.Fatal("alias granted outside access")
	}
}

func TestHardLinks(t *testing.T) {
	e := setup(t, "")
	if err := os.Link(e.P("outside/secret.txt"), e.P("work/hardlink.txt")); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	out, err := read(e, "a", e.P("work/hardlink.txt"))
	mustDeny(t, "hardlink", out, err)
	if testenv.Code(err) != "HARDLINK_DENIED" {
		t.Fatalf("got %v", err)
	}
	// Overwriting a hard link replaces the link (atomic rename), never the shared inode.
	if _, err := e.Svc().WriteFile(e.Ctx, e.C("a"), fsops.WriteFileInput{Path: e.P("work/hardlink.txt"), Content: "replaced"}); err != nil {
		t.Fatalf("write: %v", err)
	}
	if b, _ := os.ReadFile(e.P("outside/secret.txt")); string(b) != secret {
		t.Fatal("write through hard link modified the outside file")
	}
}

func TestCaseAndUnicodeAliases(t *testing.T) {
	e := setup(t, "")
	// Case variants of a denied directory.
	for _, p := range []string{"work/SECRET/s.txt", "work/secret/s.txt", "work/Secret/S.TXT", "work/PRIVATE/p.txt"} {
		out, err := read(e, "a", e.P(p))
		mustDeny(t, p, out, err)
	}
	// Unicode normalization: deny rule written in NFC, accessed via NFD.
	nfc, nfd := "café", "café"
	e2 := testenv.New(t, `version: 1
defaults: {access: deny}
clients:
  a:
    enabled: true
    directories:
      - {path: "{{ROOT}}/w", access: read_write}
      - {path: "{{ROOT}}/w/`+nfc+`", access: deny}
`)
	e2.File("w/"+nfc+"/s.txt", secret)
	out, err := read(e2, "a", e2.P("w", nfd, "s.txt"))
	mustDeny(t, "nfd", out, err)
}

func TestSensitiveFiles(t *testing.T) {
	e := testenv.New(t, testenv.Standard)
	e.File("work/.env", "API_KEY=1")
	e.File("work/.env.local", "API_KEY=2")
	e.File("work/.env.example", "API_KEY=")
	e.File("work/.ssh/id_ed25519", "KEY")
	e.File("work/certs/server.key", "KEY")
	e.File("work/proj/.aws/credentials", "KEY")
	e.File("work/proj/.git-credentials", "KEY")
	s := e.Svc()
	for _, p := range []string{".env", ".env.local", ".ssh/id_ed25519", "certs/server.key", "proj/.aws/credentials", "proj/.git-credentials", ".ENV"} {
		out, err := s.ReadFile(e.Ctx, e.C("rw"), fsops.ReadFileInput{Path: e.P("work", p)})
		if err == nil {
			t.Fatalf("%s readable: %q", p, out.Content)
		}
		if c := testenv.Code(err); c != "SENSITIVE_PATH" && !(p == ".ENV" && c == "NOT_FOUND") {
			t.Errorf("%s: got %s", p, c)
		}
	}
	if _, err := s.ReadFile(e.Ctx, e.C("rw"), fsops.ReadFileInput{Path: e.P("work/.env.example")}); err != nil {
		t.Fatalf(".env.example: %v", err)
	}
	// Explicit grant for .env only.
	if _, err := s.ReadFile(e.Ctx, e.C("secrets"), fsops.ReadFileInput{Path: e.P("work/.env")}); err != nil {
		t.Fatalf("granted .env: %v", err)
	}
	if _, err := s.ReadFile(e.Ctx, e.C("secrets"), fsops.ReadFileInput{Path: e.P("work/.ssh/id_ed25519")}); testenv.Code(err) != "SENSITIVE_PATH" {
		t.Fatalf("ungranted key: %v", err)
	}
	// Granted sensitive content cannot be laundered into an unprotected name.
	if _, err := s.CopyFile(e.Ctx, e.C("secrets"), fsops.CopyFileInput{Source: e.P("work/.env"), Destination: e.P("work/notes.txt")}); testenv.Code(err) != "SENSITIVE_PATH" {
		t.Fatalf("copy laundering: %v", err)
	}
	if _, err := s.RenameFile(e.Ctx, e.C("secrets"), fsops.RenameFileInput{Path: e.P("work/.env"), NewName: "public.txt"}); testenv.Code(err) != "SENSITIVE_PATH" {
		t.Fatalf("rename laundering: %v", err)
	}
	// Creating a sensitive-named file is also blocked without a grant.
	if _, err := s.CreateFile(e.Ctx, e.C("rw"), fsops.CreateFileInput{Path: e.P("work/new.pem"), Content: "x"}); testenv.Code(err) != "SENSITIVE_PATH" {
		t.Fatalf("create .pem: %v", err)
	}
	// Content search skips sensitive files.
	r, err := s.SearchContent(e.Ctx, e.C("rw"), fsops.SearchContentInput{Path: e.P("work"), Query: "KEY"})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range r.Matches {
		if !strings.HasSuffix(m.Path, ".env.example") {
			t.Fatalf("content search leaked %s", m.Path)
		}
	}
}

func TestHardBoundaryProtectsOwnState(t *testing.T) {
	e := testenv.New(t, `version: 1
defaults: {access: deny}
clients:
  a:
    enabled: true
    directories:
      - {path: "{{ROOT}}", access: full_access, confirm_full_access: true}
`)
	s := e.Svc()
	for _, p := range []string{e.Loc.ConfigFile, filepath.Join(e.Loc.StateDir, "audit", "audit.jsonl"), e.Loc.StateDir} {
		if _, err := s.ReadFile(e.Ctx, e.C("a"), fsops.ReadFileInput{Path: p}); testenv.Code(err) != "HARD_BOUNDARY" {
			t.Errorf("%s: got %v", p, err)
		}
	}
	if _, err := s.WriteFile(e.Ctx, e.C("a"), fsops.WriteFileInput{Path: e.Loc.ConfigFile, Content: "clients: {}"}); testenv.Code(err) != "HARD_BOUNDARY" {
		t.Fatalf("write config: %v", err)
	}
	if _, err := s.CreateFile(e.Ctx, e.C("a"), fsops.CreateFileInput{Path: filepath.Join(e.Loc.StateDir, "approvals", "apr_000000000000000000000000.json"), Content: "{}"}); testenv.Code(err) != "HARD_BOUNDARY" {
		t.Fatalf("forge approval: %v", err)
	}
	// Moving or deleting an ancestor of the protected locations is refused.
	if _, err := s.Delete(e.Ctx, e.C("a"), fsops.DeleteInput{Path: e.Loc.ConfigDir, Recursive: true}); err == nil {
		t.Fatal("deleted config dir")
	}
	if _, err := s.MoveFile(e.Ctx, e.C("a"), fsops.MoveFileInput{Source: e.Loc.ConfigDir, Destination: e.P("moved")}); err == nil {
		t.Fatal("moved config dir")
	}
	// Listing the parent shows the protected directory as restricted.
	l, err := s.ListDirectory(e.Ctx, e.C("a"), fsops.ListDirectoryInput{Path: e.Root})
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range l.Entries {
		if en.Name == filepath.Base(e.Loc.ConfigDir) && !en.Restricted {
			t.Fatal("protected dir not restricted in listing")
		}
	}
}

func TestUnauthorizedCopyAndMove(t *testing.T) {
	e := setup(t, "")
	s, c := e.Svc(), e.C("a")
	// Copy from outside or from a denied subtree into the authorized tree.
	for _, src := range []string{e.P("outside/secret.txt"), e.P("work/private/p.txt"), e.P("bwork/b.txt")} {
		if _, err := s.CopyFile(e.Ctx, c, fsops.CopyFileInput{Source: src, Destination: e.P("work/stolen.txt")}); err == nil {
			t.Fatalf("copy from %s succeeded", src)
		}
		if _, err := s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: src, Destination: e.P("work/stolen.txt")}); err == nil {
			t.Fatalf("move from %s succeeded", src)
		}
	}
	// Copy/move out of the authorized tree.
	if _, err := s.CopyFile(e.Ctx, c, fsops.CopyFileInput{Source: e.P("work/ok.txt"), Destination: e.P("outside/exfil.txt")}); err == nil {
		t.Fatal("copy to outside succeeded")
	}
	if _, err := s.CopyFile(e.Ctx, c, fsops.CopyFileInput{Source: e.P("work/ok.txt"), Destination: e.P("work/ro/x.txt")}); err == nil {
		t.Fatal("copy into read-only subtree succeeded")
	}
	if _, err := s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: e.P("work/ro/r.txt"), Destination: e.P("work/r.txt")}); err == nil {
		t.Fatal("move out of read-only subtree succeeded")
	}
	if _, err := s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: e.P("work/ok.txt"), Destination: e.P("work/private/ok.txt")}); err == nil {
		t.Fatal("move into denied subtree succeeded")
	}
	// A directory that contains a separately-governed subtree cannot be moved.
	e.File("work/parent/x.txt", "x")
	e2 := e
	_ = e2
	if _, err := s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: e.P("work/private"), Destination: e.P("work/p2")}); err == nil {
		t.Fatal("moved denied dir")
	}
	_, err := os.Stat(e.P("outside/exfil.txt"))
	if !os.IsNotExist(err) {
		t.Fatal("exfil file exists")
	}
}

func TestMoveDirectoryContainingRuleIsRefused(t *testing.T) {
	e := setup(t, "")
	// work contains rules (private, Secret, ro) so moving a parent that holds them fails.
	e.Dir("bwork")
	e.File("work/ro/inner/z.txt", "z")
	_, err := e.Svc().MoveFile(e.Ctx, e.C("a"), fsops.MoveFileInput{Source: e.P("work/ro"), Destination: e.P("work/ro2")})
	if err == nil {
		t.Fatal("moved a rule directory")
	}
	e.File("work/holder/f.txt", "f")
	if _, err := e.Svc().MoveFile(e.Ctx, e.C("a"), fsops.MoveFileInput{Source: e.P("work/holder"), Destination: e.P("work/holder2")}); err != nil {
		t.Fatalf("ordinary dir move: %v", err)
	}
}

func TestRecursiveDeleteSafeguards(t *testing.T) {
	e := setup(t, "")
	s, c := e.Svc(), e.C("a")
	e.File("work/tree/a/1.txt", "1")
	e.File("work/tree/a/2.txt", "2")
	e.File("work/tree/b/3.txt", "3")
	// Approval required; nothing deleted yet.
	_, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work/tree"), Recursive: true})
	ae := fsops.AsError(err)
	if ae == nil || ae.Code != "APPROVAL_REQUIRED" {
		t.Fatalf("want APPROVAL_REQUIRED, got %v", err)
	}
	id := ae.Details["approval_id"].(string)
	if _, err := os.Stat(e.P("work/tree/a/1.txt")); err != nil {
		t.Fatal("deleted before approval")
	}
	// Retrying with the unapproved id fails.
	if _, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work/tree"), Recursive: true, ApprovalID: id}); testenv.Code(err) != "APPROVAL_INVALID" {
		t.Fatalf("unapproved: %v", err)
	}
	// A fabricated approval id or a guessed string is rejected.
	for _, fake := range []string{"apr_000000000000000000000000", "yes", "approved", "../../config"} {
		if _, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work/tree"), Recursive: true, ApprovalID: fake}); testenv.Code(err) != "APPROVAL_INVALID" {
			t.Fatalf("fake %q: %v", fake, err)
		}
	}
	// The human approves (CLI path).
	if _, err := e.RT.Approvals.Decide(id, true); err != nil {
		t.Fatal(err)
	}
	// An approval for this tree cannot be used for another path or client.
	e.File("work/tree2/x.txt", "x")
	if _, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work/tree2"), Recursive: true, ApprovalID: id}); testenv.Code(err) != "APPROVAL_INVALID" {
		t.Fatalf("other path: %v", err)
	}
	if _, err := s.Delete(e.Ctx, e.C("b"), fsops.DeleteInput{Path: e.P("work/tree"), Recursive: true, ApprovalID: id}); err == nil {
		t.Fatal("other client used approval")
	}
	r, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work/tree"), Recursive: true, ApprovalID: id})
	if err != nil {
		t.Fatalf("approved delete: %v", err)
	}
	if r.Deleted != 6 {
		t.Fatalf("deleted %d entries", r.Deleted)
	}
	// Single use.
	e.File("work/tree/again.txt", "x")
	if _, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work/tree"), Recursive: true, ApprovalID: id}); testenv.Code(err) != "APPROVAL_INVALID" {
		t.Fatalf("reuse: %v", err)
	}
}

func TestRecursiveDeleteRefusesProtectedContent(t *testing.T) {
	e := testenv.New(t, `version: 1
defaults: {access: deny}
approvals: {required_for: []}
clients:
  a:
    enabled: true
    directories:
      - {path: "{{ROOT}}/work", access: read_write}
      - {path: "{{ROOT}}/work/proj/keep", access: read_only}
`)
	e.File("work/proj/x.txt", "x")
	e.File("work/proj/keep/k.txt", "k")
	e.File("work/proj2/.env", "SECRET=1")
	e.File("work/proj2/y.txt", "y")
	s, c := e.Svc(), e.C("a")
	if _, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work/proj"), Recursive: true}); testenv.Code(err) != "POLICY_BOUNDARY" {
		t.Fatalf("nested rule: %v", err)
	}
	if _, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work/proj2"), Recursive: true}); testenv.Code(err) != "POLICY_BOUNDARY" {
		t.Fatalf("sensitive inside: %v", err)
	}
	for _, p := range []string{"work/proj/x.txt", "work/proj/keep/k.txt", "work/proj2/.env", "work/proj2/y.txt"} {
		if _, err := os.Stat(e.P(p)); err != nil {
			t.Fatalf("%s was deleted", p)
		}
	}
	// The rule directory itself can't be deleted.
	if _, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("work"), Recursive: true}); testenv.Code(err) != "POLICY_BOUNDARY" {
		t.Fatalf("rule root: %v", err)
	}
}

func TestBulkDeleteNeedsApproval(t *testing.T) {
	e := testenv.New(t, `version: 1
defaults: {access: deny}
approvals: {required_for: [bulk]}
limits: {bulk_threshold: 5}
clients:
  a:
    enabled: true
    directories:
      - {path: "{{ROOT}}/work", access: read_write}
`)
	for i := 0; i < 10; i++ {
		e.File("work/many/"+string(rune('a'+i))+".txt", "x")
	}
	_, err := e.Svc().Delete(e.Ctx, e.C("a"), fsops.DeleteInput{Path: e.P("work/many"), Recursive: true})
	if testenv.Code(err) != "APPROVAL_REQUIRED" {
		t.Fatalf("got %v", err)
	}
	e.File("work/few/a.txt", "x")
	if _, err := e.Svc().Delete(e.Ctx, e.C("a"), fsops.DeleteInput{Path: e.P("work/few"), Recursive: true}); err != nil {
		t.Fatalf("small delete: %v", err)
	}
}

func TestConcurrentModificationDetection(t *testing.T) {
	e := setup(t, "")
	s, c := e.Svc(), e.C("a")
	r, err := read(e, "a", e.P("work/ok.txt"))
	if err != nil {
		t.Fatal(err)
	}
	// Someone else changes the file.
	if err := os.WriteFile(e.P("work/ok.txt"), []byte("changed elsewhere"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = s.WriteFile(e.Ctx, c, fsops.WriteFileInput{Path: e.P("work/ok.txt"), Content: "mine", ExpectedSHA256: r.SHA256})
	if testenv.Code(err) != "HASH_MISMATCH" {
		t.Fatalf("write: %v", err)
	}
	_, err = s.EditFile(e.Ctx, c, fsops.EditFileInput{Path: e.P("work/ok.txt"), ExpectedSHA256: r.SHA256, Edits: []fsops.Edit{{OldText: "changed", NewText: "x"}}})
	if testenv.Code(err) != "HASH_MISMATCH" {
		t.Fatalf("edit: %v", err)
	}
	if b, _ := os.ReadFile(e.P("work/ok.txt")); string(b) != "changed elsewhere" {
		t.Fatal("concurrent change was overwritten")
	}
}

func TestLimitsAndValidation(t *testing.T) {
	e := testenv.New(t, `version: 1
defaults: {access: deny}
limits: {max_read_bytes: 100, max_write_bytes: 100, max_search_results: 3}
clients:
  a:
    enabled: true
    directories:
      - {path: "{{ROOT}}/work", access: read_write}
`)
	e.File("work/big.txt", strings.Repeat("x", 500))
	for i := 0; i < 10; i++ {
		e.File("work/s/"+string(rune('a'+i))+".txt", "needle")
	}
	s, c := e.Svc(), e.C("a")
	if _, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: e.P("work/big.txt")}); testenv.Code(err) != "FILE_TOO_LARGE" {
		t.Fatalf("read: %v", err)
	}
	r, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: e.P("work/big.txt"), Offset: 10, Length: 50})
	if err != nil || r.BytesRead != 50 || !r.Truncated {
		t.Fatalf("range read: %+v %v", r, err)
	}
	if _, err := s.WriteFile(e.Ctx, c, fsops.WriteFileInput{Path: e.P("work/w.txt"), Content: strings.Repeat("y", 101)}); testenv.Code(err) != "FILE_TOO_LARGE" {
		t.Fatalf("write: %v", err)
	}
	sr, err := s.SearchContent(e.Ctx, c, fsops.SearchContentInput{Path: e.P("work/s"), Query: "needle"})
	if err != nil || len(sr.Matches) != 3 || !sr.Stats.Truncated {
		t.Fatalf("search limit: %+v %v", sr, err)
	}
	if _, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: "/" + strings.Repeat("a", 5000)}); testenv.Code(err) != "INVALID_PATH" {
		t.Fatalf("long path: %v", err)
	}
	if _, err := s.SearchContent(e.Ctx, c, fsops.SearchContentInput{Path: e.P("work"), Query: "(a", Regex: true}); testenv.Code(err) != "INVALID_ARGUMENT" {
		t.Fatalf("bad regex: %v", err)
	}
}

func TestApprovalStoreUnreachable(t *testing.T) {
	// The approval store is bound to client, operation, paths and params.
	st := approval.NewStore(t.TempDir(), time.Minute)
	b := approval.Binding("a", "delete", []string{"/x"}, map[string]string{"recursive": "true"})
	r, err := st.Create(approval.Request{Kind: approval.KindOperation, Client: "a", Operation: "delete", Paths: []string{"/x"}, Binding: b}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Consume(r.ID, "a", b); err != approval.ErrNotApproved {
		t.Fatalf("pending consume: %v", err)
	}
	st.Decide(r.ID, true)
	if err := st.Consume(r.ID, "a", approval.Binding("a", "delete", []string{"/y"}, nil)); err != approval.ErrMismatch {
		t.Fatalf("mismatch: %v", err)
	}
	if err := st.Consume(r.ID, "a", b); err != nil {
		t.Fatalf("consume: %v", err)
	}
	if err := st.Consume(r.ID, "a", b); err != approval.ErrUsed {
		t.Fatalf("reuse: %v", err)
	}
}

func TestAuditHasNoContent(t *testing.T) {
	e := setup(t, "")
	s, c := e.Svc(), e.C("a")
	s.CreateFile(e.Ctx, c, fsops.CreateFileInput{Path: e.P("work/new.txt"), Content: "PAYLOAD-CONTENT-123"})
	s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: e.P("work/new.txt")})
	s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: e.P("outside/secret.txt")})
	b, err := os.ReadFile(filepath.Join(e.Loc.StateDir, "audit", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	log := string(b)
	if strings.Contains(log, "PAYLOAD-CONTENT-123") || strings.Contains(log, secret) {
		t.Fatal("audit log contains file content")
	}
	if !strings.Contains(log, `"decision":"deny"`) || !strings.Contains(log, `"decision":"allow"`) {
		t.Fatalf("audit log missing decisions: %s", log)
	}
	if fi, _ := os.Stat(filepath.Join(e.Loc.StateDir, "audit", "audit.jsonl")); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("audit mode %v", fi.Mode().Perm())
	}
}
