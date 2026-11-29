package integration

import (
	"testing"

	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
	"github.com/mborchuk/ai-filesystem-access/internal/testenv"
)

// Every tool must fail closed (not panic, not succeed) with a broken config.
func TestAllToolsFailClosedOnInvalidConfig(t *testing.T) {
	e := setup(t)
	e.WriteConfig("version: 1\ndefaults: {access: read_write}\n")
	s, c, p := e.Svc(), e.C("rw"), e.P("work/a.txt")
	errs := map[string]error{}
	_, errs["list"] = s.ListDirectory(e.Ctx, c, fsops.ListDirectoryInput{Path: e.P("work")})
	_, errs["read"] = s.ReadFile(e.Ctx, c, fsops.ReadFileInput{Path: p})
	r, _ := s.ReadMultipleFiles(e.Ctx, c, fsops.ReadMultipleFilesInput{Paths: []string{p}})
	if r != nil && r.Results[0].File != nil {
		t.Error("multi read succeeded")
	}
	_, errs["search"] = s.SearchFiles(e.Ctx, c, fsops.SearchFilesInput{Path: e.P("work"), Pattern: "*"})
	_, errs["content"] = s.SearchContent(e.Ctx, c, fsops.SearchContentInput{Path: e.P("work"), Query: "x"})
	_, errs["info"] = s.GetFileInfo(e.Ctx, c, fsops.GetFileInfoInput{Path: p})
	_, errs["hash"] = s.GetFileHash(e.Ctx, c, fsops.GetFileHashInput{Path: p})
	_, errs["perms"] = s.GetPermissions(e.Ctx, c)
	_, errs["check"] = s.CheckAccess(e.Ctx, c, fsops.CheckAccessInput{Path: p})
	_, errs["create"] = s.CreateFile(e.Ctx, c, fsops.CreateFileInput{Path: e.P("work/n"), Content: "x"})
	_, errs["write"] = s.WriteFile(e.Ctx, c, fsops.WriteFileInput{Path: p, Content: "x"})
	_, errs["edit"] = s.EditFile(e.Ctx, c, fsops.EditFileInput{Path: p, Edits: []fsops.Edit{{OldText: "h", NewText: "j"}}})
	_, errs["mkdir"] = s.CreateDirectory(e.Ctx, c, fsops.CreateDirectoryInput{Path: e.P("work/d")})
	_, errs["copy"] = s.CopyFile(e.Ctx, c, fsops.CopyFileInput{Source: p, Destination: e.P("work/c")})
	_, errs["move"] = s.MoveFile(e.Ctx, c, fsops.MoveFileInput{Source: p, Destination: e.P("work/m")})
	_, errs["rename"] = s.RenameFile(e.Ctx, c, fsops.RenameFileInput{Path: p, NewName: "r"})
	_, errs["delete"] = s.Delete(e.Ctx, c, fsops.DeleteInput{Path: p})
	_, errs["request"] = s.RequestPermission(e.Ctx, c, fsops.RequestPermissionInput{Path: p, Access: "read_only", Reason: "x"})
	_, errs["audit"] = s.AuditSummary(e.Ctx, c, fsops.AuditSummaryInput{})
	for k, err := range errs {
		if testenv.Code(err) != "CONFIG_INVALID" {
			t.Errorf("%s: want CONFIG_INVALID, got %v", k, err)
		}
	}
}
