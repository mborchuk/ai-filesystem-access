package security

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mborchuk/ai-filesystem-access/internal/approval"
	"github.com/mborchuk/ai-filesystem-access/internal/audit"
	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
	"github.com/mborchuk/ai-filesystem-access/internal/mcpserver"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
	"github.com/mborchuk/ai-filesystem-access/internal/testenv"
)

const askConfig = `version: 1
approvals: {required_for: [recursive_delete, bulk]}
clients:
  a:
    enabled: true
    ask_for_access: true
    directories:
      - {path: "{{ROOT}}/work", access: read_write}
      - {path: "{{ROOT}}/work/ro", access: read_only}
      - {path: "{{ROOT}}/home/private", access: deny}
  b:
    enabled: true
    ask_for_access: true
    directories: []
  strict:
    enabled: true
    directories: []
`

func askEnv(t *testing.T) *testenv.Env {
	e := testenv.New(t, askConfig)
	t.Setenv("HOME", e.Dir("home"))
	t.Setenv("USERPROFILE", e.P("home"))
	e.File("work/in.txt", "in")
	e.File("work/ro/r.txt", "ro")
	e.File("home/docs/one.txt", "one")
	e.File("home/docs/two.txt", "two")
	e.File("home/docs/.env", "SECRET=1")
	e.File("home/private/p.txt", "private")
	e.File("home/.ssh/id_rsa", "KEY")
	return e
}

func askRead(e *testenv.Env, client, p string) error {
	_, err := e.Svc().ReadFile(e.Ctx, e.C(client), fsops.ReadFileInput{Path: p})
	return err
}

func askWrite(e *testenv.Env, client, p string) error {
	_, err := e.Svc().WriteFile(e.Ctx, e.C(client), fsops.WriteFileInput{Path: p, Content: "new"})
	return err
}

func want(t *testing.T, err error, code string) {
	t.Helper()
	if got := testenv.Code(err); got != code {
		t.Fatalf("want code %q, got %q (%v)", code, got, err)
	}
}

func pending(e *testenv.Env) (out []*approval.Request) {
	l, _ := e.RT.Approvals.List()
	for _, r := range l {
		if r.Status == approval.StatusPending {
			out = append(out, r)
		}
	}
	return out
}

// allow does what the CLI does when the user approves err's request.
func allow(t *testing.T, e *testenv.Env, err error, once bool) *approval.Grant {
	t.Helper()
	want(t, err, "APPROVAL_REQUIRED")
	r, derr := e.RT.Approvals.Decide(fsops.AsError(err).Details["approval_id"].(string), true)
	if derr != nil {
		t.Fatal(derr)
	}
	g := approval.Grant{Request: r.ID, Client: r.Client, Path: r.Paths[0], Exact: r.Exact, Access: r.RequestedAccess, Once: once}
	if once {
		g.Operations = policy.OnceOperations(policy.Operation(r.Operation))
	}
	ng, gerr := e.RT.Grants.Create(g, time.Hour)
	if gerr != nil {
		t.Fatal(gerr)
	}
	return ng
}

func TestAskIsOffByDefault(t *testing.T) {
	e := askEnv(t)
	want(t, askRead(e, "strict", e.P("home/docs/one.txt")), "NO_MATCHING_RULE")
	if len(pending(e)) != 0 {
		t.Fatal("a request was created for a client without ask mode")
	}
}

func TestAskGrantsOnlyWhatWasApproved(t *testing.T) {
	e := askEnv(t)
	one, two := e.P("home/docs/one.txt"), e.P("home/docs/two.txt")
	err := askRead(e, "a", one)
	want(t, err, "APPROVAL_REQUIRED")
	want(t, askRead(e, "a", one), "APPROVAL_REQUIRED")
	if n := len(pending(e)); n != 1 {
		t.Fatalf("identical requests must be reused, got %d", n)
	}
	g := allow(t, e, err, false)
	want(t, askRead(e, "a", one), "")
	want(t, askRead(e, "a", one), "")
	want(t, askRead(e, "a", two), "APPROVAL_REQUIRED") // sibling
	want(t, askRead(e, "b", one), "APPROVAL_REQUIRED") // other client
	want(t, askRead(e, "strict", one), "NO_MATCHING_RULE")

	// Reading does not include writing; writing is asked for separately.
	werr := askWrite(e, "a", one)
	want(t, werr, "APPROVAL_REQUIRED")
	if b, _ := os.ReadFile(one); string(b) != "one" {
		t.Fatal("file written before approval")
	}
	allow(t, e, werr, false)
	want(t, askWrite(e, "a", one), "")
	if b, _ := os.ReadFile(one); string(b) != "new" {
		t.Fatalf("content %q", b)
	}
	want(t, askWrite(e, "a", two), "APPROVAL_REQUIRED")

	if err := e.RT.Grants.Revoke(g.ID); err != nil {
		t.Fatal(err)
	}
}

func TestAskGrantExpiresAndCanBeRevoked(t *testing.T) {
	e := askEnv(t)
	one := e.P("home/docs/one.txt")
	g := allow(t, e, askRead(e, "a", one), false)
	want(t, askRead(e, "a", one), "")
	if err := e.RT.Grants.Revoke(g.ID); err != nil {
		t.Fatal(err)
	}
	want(t, askRead(e, "a", one), "APPROVAL_REQUIRED")
	if _, err := e.RT.Grants.Create(approval.Grant{Client: "a", Path: one, Exact: true, Access: "read_only"}, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	want(t, askRead(e, "a", one), "APPROVAL_REQUIRED")
}

func TestAskNeverOffersProtectedPaths(t *testing.T) {
	e := askEnv(t)
	for p, code := range map[string]string{
		e.P("home/private/p.txt"): "DENIED_BY_RULE",
		e.P("home/.ssh/id_rsa"):   "SENSITIVE_PATH",
		e.P("home/docs/.env"):     "SENSITIVE_PATH",
		e.Loc.ConfigFile:          "HARD_BOUNDARY",
		filepath.Join(e.Loc.StateDir, "grants", "grt_000000000000000000000000.json"): "HARD_BOUNDARY",
		e.P("home/docs/missing.txt"): "NOT_FOUND",
	} {
		want(t, askRead(e, "a", p), code)
	}
	if d := fsops.AsError(askRead(e, "a", e.P("home/docs/.env"))).Details; d != nil {
		t.Fatalf("reports a grant that does not exist: %v", d)
	}
	// A configured rule decides: ask mode never widens it.
	want(t, askWrite(e, "a", e.P("work/ro/r.txt")), "OPERATION_NOT_PERMITTED")
	if n := len(pending(e)); n != 0 {
		t.Fatalf("%d requests were created", n)
	}
	// Even a grant that exists on disk does not open them.
	for _, p := range []string{"home/private/p.txt", "home/.ssh/id_rsa", "work/ro/r.txt"} {
		if _, err := e.RT.Grants.Create(approval.Grant{Client: "a", Path: e.P(p), Exact: true, Access: "read_write"}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	want(t, askRead(e, "a", e.P("home/private/p.txt")), "DENIED_BY_RULE")
	want(t, askRead(e, "a", e.P("home/.ssh/id_rsa")), "SENSITIVE_PATH")
	want(t, askWrite(e, "a", e.P("work/ro/r.txt")), "OPERATION_NOT_PERMITTED")
}

func TestAskRefusesBroadDirectories(t *testing.T) {
	e := askEnv(t)
	for _, p := range []string{e.P("home"), e.Root, filepath.VolumeName(e.Root) + string(filepath.Separator)} {
		_, err := e.Svc().ListDirectory(e.Ctx, e.C("a"), fsops.ListDirectoryInput{Path: p})
		want(t, err, "SCOPE_TOO_BROAD")
		_, err = e.Svc().RequestPermission(e.Ctx, e.C("a"), fsops.RequestPermissionInput{Path: p, Access: "read_only", Reason: "x"})
		want(t, err, "SCOPE_TOO_BROAD")
	}
}

func TestAskDirectoryGrant(t *testing.T) {
	e := askEnv(t)
	list := func() (*fsops.ListDirectoryOutput, error) {
		return e.Svc().ListDirectory(e.Ctx, e.C("a"), fsops.ListDirectoryInput{Path: e.P("home/docs")})
	}
	_, err := list()
	allow(t, e, err, false)
	if _, err := list(); err != nil {
		t.Fatal(err)
	}
	want(t, askRead(e, "a", e.P("home/docs/one.txt")), "")
	want(t, askRead(e, "a", e.P("home/docs/.env")), "SENSITIVE_PATH")
	want(t, askWrite(e, "a", e.P("home/docs/one.txt")), "APPROVAL_REQUIRED")
	out, err := e.Svc().SearchContent(e.Ctx, e.C("a"), fsops.SearchContentInput{Path: e.P("home/docs"), Query: "SECRET"})
	if err != nil || len(out.Matches) != 0 {
		t.Fatalf("sensitive content found: %+v %v", out, err)
	}
}

func TestAskGrantDoesNotFollowSwappedPath(t *testing.T) {
	e := askEnv(t)
	one := e.P("home/docs/one.txt")
	allow(t, e, askRead(e, "a", one), false)
	target := e.File("home/other/target.txt", "target")
	os.Remove(one)
	e.Symlink(target, "home/docs/one.txt")
	want(t, askRead(e, "a", one), "SYMLINK_DENIED")
	want(t, askRead(e, "a", target), "APPROVAL_REQUIRED")

	// A parent directory swapped for a link invalidates the grant too.
	two := e.P("home/docs/two.txt")
	allow(t, e, askRead(e, "a", two), false)
	want(t, askRead(e, "a", two), "")
	e.File("home/evil/two.txt", "evil")
	if err := os.Rename(e.P("home/docs"), e.P("home/docs-old")); err != nil {
		t.Fatal(err)
	}
	e.Symlink(e.P("home/evil"), "home/docs")
	want(t, askRead(e, "a", two), "APPROVAL_REQUIRED")

	// A file grant never turns into a tree grant.
	f := e.File("home/f", "x")
	allow(t, e, askRead(e, "a", f), false)
	os.Remove(f)
	e.File("home/f/inner.txt", "inner")
	want(t, askRead(e, "a", e.P("home/f/inner.txt")), "APPROVAL_REQUIRED")
}

func TestAskThroughSymlinkInsideRuleStaysDenied(t *testing.T) {
	e := askEnv(t)
	e.Symlink(e.P("home/docs/one.txt"), "work/link")
	want(t, askRead(e, "a", e.P("work/link")), "SYMLINK_DENIED")
}

func TestAskSingleUse(t *testing.T) {
	e := askEnv(t)
	one := e.P("home/docs/one.txt")
	allow(t, e, askRead(e, "a", one), true)
	// Another operation neither works nor spends the approval.
	_, err := e.Svc().GetFileInfo(e.Ctx, e.C("a"), fsops.GetFileInfoInput{Path: one})
	want(t, err, "APPROVAL_REQUIRED")
	if _, err := e.Svc().CheckAccess(e.Ctx, e.C("a"), fsops.CheckAccessInput{Path: one, Operation: "read"}); err != nil {
		t.Fatal(err)
	}
	want(t, askRead(e, "a", one), "")
	want(t, askRead(e, "a", one), "APPROVAL_REQUIRED")
}

func TestAskSingleUseIsClaimedOnce(t *testing.T) {
	e := askEnv(t)
	one := e.P("home/docs/one.txt")
	allow(t, e, askRead(e, "a", one), true)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 20 {
		wg.Go(func() {
			if askRead(e, "a", one) == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("a single-use approval was used %d times", ok)
	}
}

func TestAskTwoPathOperationWithSingleUse(t *testing.T) {
	e := askEnv(t)
	src, dst := e.P("home/docs/one.txt"), e.P("home/docs/copy.txt")
	cp := func() error {
		_, err := e.Svc().CopyFile(e.Ctx, e.C("a"), fsops.CopyFileInput{Source: src, Destination: dst})
		return err
	}
	allow(t, e, cp(), true) // source
	allow(t, e, cp(), true) // destination; the source approval must survive this
	want(t, cp(), "")
	if b, _ := os.ReadFile(dst); string(b) != "one" {
		t.Fatalf("copy content %q", b)
	}
	os.Remove(dst)
	want(t, cp(), "APPROVAL_REQUIRED")
}

func TestAskCreateMoveDelete(t *testing.T) {
	e := askEnv(t)
	s, c := e.Svc(), e.C("a")
	n := e.P("home/docs/new.txt")
	create := func() error {
		_, err := s.CreateFile(e.Ctx, c, fsops.CreateFileInput{Path: n, Content: "n"})
		return err
	}
	allow(t, e, create(), false)
	want(t, create(), "")
	mv := func() error {
		_, err := s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: n, Destination: e.P("work/new.txt")})
		return err
	}
	allow(t, e, mv(), true)
	want(t, mv(), "")
	del := func() error {
		_, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("home/docs/two.txt")})
		return err
	}
	allow(t, e, del(), true)
	want(t, del(), "")
	if _, err := os.Stat(e.P("home/docs/two.txt")); !os.IsNotExist(err) {
		t.Fatal("not deleted")
	}
	// Whole trees are never requested automatically.
	_, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: e.P("home/docs"), Recursive: true})
	want(t, err, "NO_MATCHING_RULE")
}

func TestAskRemembersDenial(t *testing.T) {
	e := askEnv(t)
	one := e.P("home/docs/one.txt")
	err := askRead(e, "a", one)
	if _, derr := e.RT.Approvals.Decide(fsops.AsError(err).Details["approval_id"].(string), false); derr != nil {
		t.Fatal(derr)
	}
	want(t, askRead(e, "a", one), "DENIED_BY_USER")
	if len(pending(e)) != 0 {
		t.Fatal("asked again after a denial")
	}
}

func TestAskIgnoresForgedGrants(t *testing.T) {
	e := askEnv(t)
	dir := mcpserver.GrantsDir(e.Loc)
	os.MkdirAll(dir, 0o700)
	one := e.P("home/docs/one.txt")
	body := `{"id":"grt_ID","client":"a","path":"` + filepath.ToSlash(one) + `","exact":true,"access":"ACC","expires":"2999-01-01T00:00:00Z"}`
	id := strings.Repeat("0", 24)
	for name, data := range map[string]string{
		"grt_" + strings.Repeat("1", 24) + ".json": strings.ReplaceAll(strings.ReplaceAll(body, "ID", id), "ACC", "read_only"),   // id mismatch
		"grt_" + id + ".json":                      strings.ReplaceAll(strings.ReplaceAll(body, "ID", id), "ACC", "full_access"), // not grantable
		"grt_x.json":                               "{",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want(t, askRead(e, "a", one), "APPROVAL_REQUIRED")
}

func TestAskCheckAccessAndPermissions(t *testing.T) {
	e := askEnv(t)
	one := e.P("home/docs/one.txt")
	out, err := e.Svc().CheckAccess(e.Ctx, e.C("a"), fsops.CheckAccessInput{Path: one, Operation: "read"})
	if err != nil || out.Allowed || !out.CanAsk {
		t.Fatalf("%+v %v", out, err)
	}
	if len(pending(e)) != 0 {
		t.Fatal("check_access must not create requests")
	}
	allow(t, e, askRead(e, "a", one), false)
	p, err := e.Svc().GetPermissions(e.Ctx, e.C("a"))
	if err != nil || p.DefaultAccess != "ask" || len(p.TemporaryAccess) != 1 || p.TemporaryAccess[0].Path != one {
		t.Fatalf("%+v %v", p, err)
	}
	p, err = e.Svc().GetPermissions(e.Ctx, e.C("b"))
	if err != nil || len(p.TemporaryAccess) != 0 {
		t.Fatalf("other client sees the grant: %+v %v", p, err)
	}
	// The audit log links the access to the approval.
	want(t, askRead(e, "a", one), "")
	evs, _ := audit.Read(mcpserver.AuditDir(e.Loc), audit.Filter{Client: "a"})
	if last := evs[len(evs)-1]; last.Decision != "allow" || last.ApprovalID == "" {
		t.Fatalf("%+v", last)
	}
}

func TestExactRuleCoversOnlyItsPath(t *testing.T) {
	e := askEnv(t)
	e.WriteConfig(`version: 1
clients:
  a:
    enabled: true
    directories:
      - {path: "{{ROOT}}/home/docs/one.txt", access: read_write, exact: true}
`)
	want(t, askRead(e, "a", e.P("home/docs/one.txt")), "")
	want(t, askWrite(e, "a", e.P("home/docs/one.txt")), "")
	want(t, askRead(e, "a", e.P("home/docs/two.txt")), "NO_MATCHING_RULE")
	os.Remove(e.P("home/docs/one.txt"))
	e.Symlink(e.P("home/docs/two.txt"), "home/docs/one.txt")
	want(t, askRead(e, "a", e.P("home/docs/one.txt")), "NO_MATCHING_RULE")
}
