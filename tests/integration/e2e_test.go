package integration

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mborchuk/ai-filesystem-access/internal/testenv"
)

// TestStdioBinaryEndToEnd builds the real binary and drives it as an MCP
// client would: a child process speaking JSON-RPC over stdin/stdout.
func TestStdioBinaryEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	e := setup(t)
	bin := filepath.Join(t.TempDir(), "ai-filesystem-access")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, "../../cmd/ai-filesystem-access")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "serve", "--client", "ro", "--config", e.Loc.ConfigFile)
	cmd.Env = append(os.Environ(), "AI_FILESYSTEM_ACCESS_STATE_DIR="+e.Loc.StateDir)
	ctx := context.Background()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "1"}, nil).Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	tools, err := cs.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != len(expectedTools) {
		t.Fatalf("tools: %v %v", tools, err)
	}
	if r, out := call(t, cs, "read_file", map[string]any{"path": e.P("work/a.txt")}); r.IsError {
		t.Fatalf("read: %v", out)
	}
	if _, out := call(t, cs, "write_file", map[string]any{"path": e.P("work/a.txt"), "content": "x"}); errCode(out) != "OPERATION_NOT_PERMITTED" {
		t.Fatalf("write: %v", out)
	}
	if _, out := call(t, cs, "read_file", map[string]any{"path": e.P("outside/x.txt")}); errCode(out) != "NO_MATCHING_RULE" {
		t.Fatalf("outside: %v", out)
	}
	_ = testenv.Code
}
