package security

import (
	"os"
	"strings"
	"testing"

	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
	"github.com/mborchuk/ai-filesystem-access/internal/testenv"
)

const approvalsCfg = `version: 1
defaults: {access: deny}
approvals: {required_for: [overwrite, recursive_delete]}
clients:
  c:
    enabled: true
    directories:
      - {path: "{{ROOT}}/work", access: read_write}
      - {path: "{{ROOT}}/guarded", access: read_write, require_approval: [move]}
      - {path: "{{ROOT}}/granted", access: read_write, allow_sensitive: [".config/gcloud"]}
      - {path: "{{ROOT}}/work/new/closed", access: deny}
`

// approve returns the id of the request that err asks for, approved.
func approve(t *testing.T, e *testenv.Env, err error) string {
	t.Helper()
	want(t, err, "APPROVAL_REQUIRED")
	id := fsops.AsError(err).Details["approval_id"].(string)
	if _, err := e.RT.Approvals.Decide(id, true); err != nil {
		t.Fatal(err)
	}
	return id
}

func content(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestApprovedCopyIsBoundToTheContent(t *testing.T) {
	e := testenv.New(t, approvalsCfg)
	src, dst := e.File("work/src.txt", "GOOD"), e.File("work/dst.txt", "old")
	in := fsops.CopyFileInput{Source: src, Destination: dst, Overwrite: true}
	_, err := e.Svc().CopyFile(e.Ctx, e.C("c"), in)
	in.ApprovalID = approve(t, e, err)

	e.File("work/src.txt", "EVIL") // same size
	_, err = e.Svc().CopyFile(e.Ctx, e.C("c"), in)
	want(t, err, "APPROVAL_INVALID")
	if got := content(t, dst); got != "old" {
		t.Fatalf("destination is %q", got)
	}
	e.File("work/src.txt", "GOOD")
	if _, err = e.Svc().CopyFile(e.Ctx, e.C("c"), in); err != nil {
		t.Fatal(err)
	}
	if got := content(t, dst); got != "GOOD" {
		t.Fatalf("destination is %q", got)
	}
}

func TestApprovedDeleteIsBoundToTheEntries(t *testing.T) {
	e := testenv.New(t, approvalsCfg)
	e.File("work/build/out.txt", "junk")
	e.File("work/thesis.txt", "important")
	in := fsops.DeleteInput{Path: e.P("work/build"), Recursive: true}
	_, err := e.Svc().Delete(e.Ctx, e.C("c"), in)
	in.ApprovalID = approve(t, e, err)

	// Swap the approved entry for another file of the same name.
	if _, err := e.Svc().Delete(e.Ctx, e.C("c"), fsops.DeleteInput{Path: e.P("work/build/out.txt")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Svc().MoveFile(e.Ctx, e.C("c"), fsops.MoveFileInput{Source: e.P("work/thesis.txt"), Destination: e.P("work/build/out.txt")}); err != nil {
		t.Fatal(err)
	}
	_, err = e.Svc().Delete(e.Ctx, e.C("c"), in)
	want(t, err, "APPROVAL_INVALID")
	if got := content(t, e.P("work/build/out.txt")); got != "important" {
		t.Fatalf("file is %q", got)
	}
}

func TestMoveNeedsTheApprovalOfEitherSide(t *testing.T) {
	e := testenv.New(t, approvalsCfg)
	e.Dir("guarded")
	in := fsops.MoveFileInput{Source: e.File("work/x.txt", "x"), Destination: e.P("guarded/x.txt")}
	_, err := e.Svc().MoveFile(e.Ctx, e.C("c"), in)
	in.ApprovalID = approve(t, e, err)
	if _, err := e.Svc().MoveFile(e.Ctx, e.C("c"), in); err != nil {
		t.Fatal(err)
	}
	_, err = e.Svc().MoveFile(e.Ctx, e.C("c"), fsops.MoveFileInput{Source: in.Destination, Destination: in.Source})
	want(t, err, "APPROVAL_REQUIRED")
}

func TestMovedDirectoryKeepsItsProtection(t *testing.T) {
	e := testenv.New(t, approvalsCfg)
	e.File("granted/.config/gcloud/creds", "SECRET")
	e.Dir("work")
	for _, dst := range []string{"work/conf", "work/.config", "granted/conf"} {
		_, err := e.Svc().MoveFile(e.Ctx, e.C("c"), fsops.MoveFileInput{Source: e.P("granted/.config"), Destination: e.P(dst)})
		if c := testenv.Code(err); c != "SENSITIVE_PATH" && c != "POLICY_BOUNDARY" {
			t.Errorf("move to %s: %q", dst, c)
		}
	}
	_, err := e.Svc().RenameFile(e.Ctx, e.C("c"), fsops.RenameFileInput{Path: e.P("granted/.config"), NewName: "conf"})
	want(t, err, "SENSITIVE_PATH")
	// An entry may not land where a deny rule waits for a folder that does not exist yet.
	e.File("work/old/closed/f.txt", "f")
	_, err = e.Svc().MoveFile(e.Ctx, e.C("c"), fsops.MoveFileInput{Source: e.P("work/old"), Destination: e.P("work/new")})
	want(t, err, "POLICY_BOUNDARY")
	// Keeping the protected name inside the granted folder is fine.
	e.Dir("granted/sub")
	if _, err := e.Svc().MoveFile(e.Ctx, e.C("c"), fsops.MoveFileInput{Source: e.P("granted/.config"), Destination: e.P("granted/sub/.config")}); err != nil {
		t.Fatal(err)
	}
}

// Answers about paths without access must not depend on what is there.
func TestExistenceOutsideRulesIsNotRevealed(t *testing.T) {
	e := testenv.New(t, testenv.Standard)
	e.File("work/a.txt", "a")
	s, c := e.Svc(), e.C("rw")
	probes := map[string]func(p string) error{
		"write_file with hash": func(p string) error {
			_, err := s.WriteFile(e.Ctx, c, fsops.WriteFileInput{Path: p, Content: "z", ExpectedSHA256: "00"})
			return err
		},
		"move_file destination": func(p string) error {
			_, err := s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: e.P("work/a.txt"), Destination: p})
			return err
		},
		"read_file below": func(p string) error {
			_, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: p + "/x"})
			return err
		},
	}
	for _, dir := range []string{"outside", "work/private", "ai-filesystem-access-config"} {
		e.File(dir+"/real.txt", "x")
		e.Symlink(e.P(dir, "real.txt"), dir+"/link")
		e.Symlink("loop", dir+"/loop")
		for name, f := range probes {
			missing := f(e.P(dir, "none.txt"))
			for _, n := range []string{"real.txt", "loop"} {
				got := f(e.P(dir, n))
				if testenv.Code(got) != testenv.Code(missing) {
					t.Errorf("%s %s/%s: %q, but %q for a missing path", name, dir, n, testenv.Code(got), testenv.Code(missing))
				}
				if strings.Contains(got.Error(), n) {
					t.Errorf("%s %s/%s: error names the path: %v", name, dir, n, got)
				}
			}
		}
		for _, n := range []string{"real.txt", "none.txt", "link"} {
			out, err := s.CheckAccess(e.Ctx, c, fsops.CheckAccessInput{Path: e.P(dir, n), Operation: "read"})
			if err != nil {
				t.Fatal(err)
			}
			if out.Allowed || out.Exists != nil || out.ResolvedPath != "" {
				t.Errorf("check_access %s/%s reveals %+v", dir, n, out)
			}
		}
	}
	// Inside the rules the answers stay precise.
	want(t, probes["read_file below"](e.P("work/a.txt")), "NOT_A_DIRECTORY")
	want(t, probes["write_file with hash"](e.P("work/none.txt")), "HASH_MISMATCH")
	want(t, probes["move_file destination"](e.P("work/a.txt")), "ALREADY_EXISTS")
	out, err := s.CheckAccess(e.Ctx, c, fsops.CheckAccessInput{Path: e.P("work/a.txt"), Operation: "read"})
	if err != nil || out.Exists == nil || !*out.Exists || out.ResolvedPath != e.P("work/a.txt") {
		t.Fatalf("%+v, %v", out, err)
	}
}

func TestSecretFileNames(t *testing.T) {
	e := testenv.New(t, testenv.Standard)
	for _, n := range []string{"id_rsa_github", "id_ed25519-prod", "id_ed25519_work", "id_rsa.bak", ".envrc", "prod.env.local",
		"credentials.csv", "client_secret_123.json", "ci_accessKeys.csv", ".htpasswd", ".s3cfg", "kubeconfig", ".codex/auth.json"} {
		_, err := e.Svc().ReadFile(e.Ctx, e.C("rw"), fsops.ReadFileInput{Path: e.File("work/"+n, "s")})
		if testenv.Code(err) != "SENSITIVE_PATH" {
			t.Errorf("%s: %q", n, testenv.Code(err))
		}
	}
	for _, n := range []string{"id_ed25519_work.pub", "id_mapping.json", "credentials.go", "auth.json", ".env.example"} {
		if _, err := e.Svc().ReadFile(e.Ctx, e.C("rw"), fsops.ReadFileInput{Path: e.File("work/"+n, "s")}); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func TestSearchPatternCountIsLimited(t *testing.T) {
	e := testenv.New(t, testenv.Standard)
	e.Dir("work")
	_, err := e.Svc().SearchFiles(e.Ctx, e.C("rw"), fsops.SearchFilesInput{Path: e.P("work"), Pattern: "*", Exclude: make([]string, 200)})
	want(t, err, "INVALID_ARGUMENT")
}
