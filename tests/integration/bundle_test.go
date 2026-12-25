package integration

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type launch struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

type manifest struct {
	Server struct {
		Config struct {
			launch
			Overrides map[string]launch `json:"platform_overrides"`
		} `json:"mcp_config"`
	} `json:"server"`
	UserConfig map[string]json.RawMessage `json:"user_config"`
	Tools      []struct {
		Name string `json:"name"`
	} `json:"tools"`
}

func readManifest(t *testing.T) manifest {
	t.Helper()
	data, err := os.ReadFile("../../packaging/mcpb/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// hostArgs expands the manifest's arguments as an MCP bundle host does: every
// chosen folder becomes an argument of its own. An option that was not filled
// in stays as it is.
func hostArgs(m manifest, chosen map[string][]string) []string {
	var out []string
	for _, a := range m.Server.Config.Args {
		key := strings.TrimSuffix(strings.TrimPrefix(a, "${user_config."), "}")
		if v, ok := chosen[key]; ok && key != a {
			out = append(out, v...)
		} else {
			out = append(out, a)
		}
	}
	return out
}

func TestBundleManifestMatchesServer(t *testing.T) {
	m := readManifest(t)
	var tools []string
	for _, x := range m.Tools {
		tools = append(tools, x.Name)
	}
	if !slices.Equal(tools, expectedTools) {
		t.Errorf("tools: %v, want %v", tools, expectedTools)
	}
	for key := range m.UserConfig {
		if !slices.Contains(m.Server.Config.Args, "${user_config."+key+"}") {
			t.Errorf("setting %s is not passed to the server", key)
		}
	}
	linux := m.Server.Config.Overrides["linux"].Args
	if len(linux) < 2 || !slices.Equal(linux[1:], m.Server.Config.Args) {
		t.Errorf("linux arguments differ: %v", linux)
	}
}

func TestServeWithChosenFolders(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := filepath.Join(t.TempDir(), "ai-filesystem-access")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/ai-filesystem-access").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file := func(rel, content string) string {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	notes, key := file("My Docs/notes.txt", "notes"), file("My Docs/.env", "SECRET=1")
	draft, other := file("drafts/draft.txt", "draft"), file("other/x.txt", "x")
	cfg := filepath.Join(root, "cfg", "config.yaml")

	connect := func(t *testing.T, chosen map[string][]string) *mcp.ClientSession {
		t.Helper()
		cmd := exec.Command(bin, hostArgs(readManifest(t), chosen)...)
		cmd.Env = append(os.Environ(), "AI_FILESYSTEM_ACCESS_CONFIG="+cfg, "AI_FILESYSTEM_ACCESS_STATE_DIR="+filepath.Join(root, "cfg", "state"))
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "host", Version: "1"}, nil).Connect(context.Background(), &mcp.CommandTransport{Command: cmd}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cs.Close() })
		return cs
	}
	expect := func(t *testing.T, cs *mcp.ClientSession, code, tool string, args map[string]any) {
		t.Helper()
		r, out := call(t, cs, tool, args)
		if code == "" && r.IsError {
			t.Errorf("%s %v: %v", tool, args["path"], out)
		} else if code != "" && errCode(out) != code {
			t.Errorf("%s %v: got %v, want %s", tool, args["path"], out, code)
		}
	}
	chosen := map[string][]string{
		// The second folder is in both lists and the third does not exist.
		"read_folders":  {filepath.Join(root, "My Docs"), filepath.Join(root, "drafts"), filepath.Join(root, "gone")},
		"write_folders": {filepath.Join(root, "drafts")},
	}

	t.Run("chosen", func(t *testing.T) {
		cs := connect(t, chosen)
		expect(t, cs, "", "read_file", map[string]any{"path": notes})
		expect(t, cs, "OPERATION_NOT_PERMITTED", "write_file", map[string]any{"path": notes, "content": "x"})
		expect(t, cs, "SENSITIVE_PATH", "read_file", map[string]any{"path": key})
		expect(t, cs, "", "write_file", map[string]any{"path": draft, "content": "new"})
		expect(t, cs, "OPERATION_NOT_PERMITTED", "delete_file", map[string]any{"path": draft})
		expect(t, cs, "NO_MATCHING_RULE", "read_file", map[string]any{"path": other})
	})
	t.Run("nothing chosen", func(t *testing.T) {
		cs := connect(t, nil)
		expect(t, cs, "NO_MATCHING_RULE", "read_file", map[string]any{"path": notes})
	})
	t.Run("configuration file wins", func(t *testing.T) {
		running := connect(t, chosen)
		expect(t, running, "", "read_file", map[string]any{"path": notes})
		file("cfg/config.yaml", "version: 1\nclients:\n  desktop-extension:\n    enabled: true\n    directories:\n      - path: \""+filepath.ToSlash(filepath.Join(root, "other"))+"\"\n        access: read_only\n")
		// Both for a running server and for one started afterwards.
		for _, cs := range []*mcp.ClientSession{running, connect(t, chosen)} {
			expect(t, cs, "", "read_file", map[string]any{"path": other})
			expect(t, cs, "NO_MATCHING_RULE", "read_file", map[string]any{"path": notes})
		}
		// Removing the file does not bring the chosen folders back.
		if err := os.Remove(cfg); err != nil {
			t.Fatal(err)
		}
		expect(t, running, "CONFIG_INVALID", "read_file", map[string]any{"path": notes})
	})
}
