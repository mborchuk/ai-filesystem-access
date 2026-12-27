package security

import (
	"os"
	"strings"
	"testing"

	"github.com/mborchuk/ai-filesystem-access/internal/audit"
	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
	"github.com/mborchuk/ai-filesystem-access/internal/mcpserver"
	"github.com/mborchuk/ai-filesystem-access/internal/testenv"
)

const auditRequired = "audit: {enabled: true, required: true}\n"

func strictEnv(t *testing.T) *testenv.Env {
	return testenv.New(t, strings.Replace(testenv.Standard, "limits:", auditRequired+"limits:", 1))
}

// With audit.required, a request that cannot be recorded changes nothing.
func TestAuditRequiredRefusesBeforeActing(t *testing.T) {
	e := strictEnv(t)
	f := e.File("work/a.txt", "SECRET-CONTENT")
	s, c := e.Svc(), e.C("rw")
	e.RT.Audit.Close()
	const want = "AUDIT_UNAVAILABLE"
	if out, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: f}); testenv.Code(err) != want || out != nil {
		t.Fatalf("read: %v %v", out, err)
	}
	if _, err := s.Delete(e.Ctx, c, fsops.DeleteInput{Path: f}); testenv.Code(err) != want {
		t.Fatalf("delete: %v", err)
	}
	if _, err := s.WriteFile(e.Ctx, c, fsops.WriteFileInput{Path: f, Content: "x"}); testenv.Code(err) != want {
		t.Fatalf("write: %v", err)
	}
	if _, err := s.CreateFile(e.Ctx, c, fsops.CreateFileInput{Path: e.P("work/new/n.txt"), Content: "x", CreateParents: true}); testenv.Code(err) != want {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: f, Destination: e.P("work/b.txt")}); testenv.Code(err) != want {
		t.Fatalf("move: %v", err)
	}
	if b, err := os.ReadFile(f); err != nil || string(b) != "SECRET-CONTENT" {
		t.Fatalf("the file changed: %q %v", b, err)
	}
	if _, err := os.Stat(e.P("work/new")); !os.IsNotExist(err) {
		t.Fatal("a directory was created")
	}
	// A refusal keeps its own reason.
	if _, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: e.P("other/x")}); testenv.Code(err) != "NO_MATCHING_RULE" {
		t.Fatalf("denied read: %v", err)
	}
}

func TestAuditRequiredRecordsStartAndResult(t *testing.T) {
	e := strictEnv(t)
	f := e.File("work/a.txt", "x")
	s, c := e.Svc(), e.C("rw")
	if _, err := s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: f}); err != nil {
		t.Fatal(err)
	}
	evs, err := audit.Read(mcpserver.AuditDir(e.Loc), audit.Filter{})
	if err != nil || len(evs) != 2 || evs[0].Decision != audit.DecisionStarted || evs[1].Decision != "allow" ||
		evs[0].Request != evs[1].Request || evs[0].ResolvedPath != f {
		t.Fatalf("%v %+v", err, evs)
	}
	sum, err := s.AuditSummary(e.Ctx, c, fsops.AuditSummaryInput{})
	if err != nil || sum.Total != 1 {
		t.Fatalf("the start was counted as a request: %+v %v", sum, err)
	}
}

// Without audit.required, a failing log does not stop requests (documented).
func TestAuditNotRequiredKeepsWorking(t *testing.T) {
	e := testenv.New(t, testenv.Standard)
	f := e.File("work/a.txt", "x")
	e.RT.Audit.Close()
	if _, err := e.Svc().ReadFile(e.Ctx, e.C("rw"), fsops.ReadFileInput{Path: f}); err != nil {
		t.Fatal(err)
	}
}
