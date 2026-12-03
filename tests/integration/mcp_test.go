package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/mcpserver"
	"github.com/mborchuk/ai-filesystem-access/internal/testenv"
)

var expectedTools = []string{"check_access", "copy_file", "create_directory", "create_file", "delete_file", "edit_file",
	"get_audit_summary", "get_file_hash", "get_file_info", "get_permissions", "list_directory", "move_file", "read_file",
	"read_multiple_files", "rename_file", "request_permission", "search_content", "search_files", "write_file"}

func connect(t *testing.T, e *testenv.Env, client string) *mcp.ClientSession {
	t.Helper()
	srv := mcpserver.New(e.Svc(), client, "stdio")
	ct, st := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := srv.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (*mcp.CallToolResult, map[string]any) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: protocol error: %v", name, err)
	}
	var m map[string]any
	if res.IsError {
		text := res.Content[0].(*mcp.TextContent).Text
		_ = json.Unmarshal([]byte(text), &m)
		if m == nil {
			m = map[string]any{"raw": text}
		}
		return res, m
	}
	b, _ := json.Marshal(res.StructuredContent)
	_ = json.Unmarshal(b, &m)
	return res, m
}

func errCode(m map[string]any) string {
	if e, ok := m["error"].(map[string]any); ok {
		return e["code"].(string)
	}
	return ""
}

func TestMCPToolDiscoveryAndSchemas(t *testing.T) {
	e := setup(t)
	cs := connect(t, e, "rw")
	lt, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range lt.Tools {
		names = append(names, tl.Name)
		if tl.Description == "" || tl.InputSchema == nil || tl.OutputSchema == nil || tl.Annotations == nil {
			t.Errorf("%s: missing description/schema/annotations", tl.Name)
		}
		for _, banned := range []string{"exec", "shell", "run", "command", "chmod"} {
			if strings.Contains(tl.Name, banned) {
				t.Errorf("unexpected tool %s", tl.Name)
			}
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, expectedTools) {
		t.Fatalf("tools: %v", names)
	}
	init := cs.InitializeResult()
	if init.ServerInfo.Name != "ai-filesystem-access" || !strings.Contains(init.Instructions, "default-deny") {
		t.Fatalf("init: %+v", init)
	}
}

func TestMCPInvocationAndEnforcement(t *testing.T) {
	e := setup(t)
	cs := connect(t, e, "rw")
	res, out := call(t, cs, "read_file", map[string]any{"path": e.P("work/a.txt")})
	if res.IsError || out["content"] != "hello\nworld\n" || out["sha256"] == "" {
		t.Fatalf("read: %v", out)
	}
	_, out = call(t, cs, "read_file", map[string]any{"path": e.P("outside/x.txt")})
	if errCode(out) != "NO_MATCHING_RULE" {
		t.Fatalf("outside: %v", out)
	}
	_, out = call(t, cs, "write_file", map[string]any{"path": e.P("work/a.txt"), "content": "new", "expected_sha256": "deadbeef"})
	if errCode(out) != "HASH_MISMATCH" {
		t.Fatalf("hash: %v", out)
	}
	_, out = call(t, cs, "edit_file", map[string]any{"path": e.P("work/a.txt"), "edits": []map[string]any{{"old_text": "world", "new_text": "there"}}})
	if out["replacements"] != float64(1) {
		t.Fatalf("edit: %v", out)
	}
	if b, _ := os.ReadFile(e.P("work/a.txt")); string(b) != "hello\nthere\n" {
		t.Fatalf("content %q", b)
	}
	_, out = call(t, cs, "check_access", map[string]any{"path": e.P("work/private/secret.txt"), "operation": "read"})
	if out["allowed"] != false || out["code"] != "DENIED_BY_RULE" {
		t.Fatalf("check: %v", out)
	}
	_, out = call(t, cs, "get_permissions", map[string]any{})
	if out["client"] != "rw" || out["default_access"] != "deny" {
		t.Fatalf("perms: %v", out)
	}
}

func TestMCPMalformedAndOversized(t *testing.T) {
	e := setup(t)
	cs := connect(t, e, "rw")
	// Missing required field / wrong type are rejected by schema validation.
	res, _ := call(t, cs, "read_file", map[string]any{})
	if !res.IsError {
		t.Fatal("missing path accepted")
	}
	res, _ = call(t, cs, "read_file", map[string]any{"path": 42})
	if !res.IsError {
		t.Fatal("wrong type accepted")
	}
	res, _ = call(t, cs, "read_file", map[string]any{"path": e.P("work/a.txt"), "unknown": true})
	if !res.IsError {
		t.Fatal("unknown property accepted")
	}
	// Client identity cannot be injected through arguments.
	res, out := call(t, cs, "read_file", map[string]any{"path": e.P("other/o.txt"), "client": "other"})
	if !res.IsError {
		t.Fatalf("client injection: %v", out)
	}
	// Oversized payload.
	_, out = call(t, cs, "create_file", map[string]any{"path": e.P("work/big.bin"), "content": strings.Repeat("x", 11<<20)})
	if errCode(out) != "FILE_TOO_LARGE" {
		t.Fatalf("oversized: %v", out)
	}
	// Unknown tool.
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "exec", Arguments: map[string]any{}}); err == nil {
		t.Fatal("unknown tool accepted")
	}
}

func TestMCPSessionIsolation(t *testing.T) {
	e := setup(t)
	a := connect(t, e, "rw")
	b := connect(t, e, "other")
	if r, _ := call(t, a, "read_file", map[string]any{"path": e.P("work/a.txt")}); r.IsError {
		t.Fatal("a denied own file")
	}
	if _, out := call(t, b, "read_file", map[string]any{"path": e.P("work/a.txt")}); errCode(out) != "NO_MATCHING_RULE" {
		t.Fatalf("b read a's file: %v", out)
	}
}

func TestMCPCancellation(t *testing.T) {
	e := setup(t)
	for i := 0; i < 200; i++ {
		e.File("work/many/"+strings.Repeat("d/", i%10)+"f"+string(rune('a'+i%26))+".txt", "needle")
	}
	cs := connect(t, e, "rw")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "search_content", Arguments: map[string]any{"path": e.P("work"), "query": "needle"}}); err == nil {
		t.Fatal("cancelled call did not fail")
	}
}

func TestHTTPTransportAuth(t *testing.T) {
	e := setup(t)
	tokA, hashA, _ := mcpserver.NewToken()
	tokB, hashB, _ := mcpserver.NewToken()
	cfg := strings.Replace(testenv.Standard, "  rw:\n    enabled: true\n", "  rw:\n    enabled: true\n    http_tokens: [{id: t1, sha256: "+hashA+", created: 2026-01-01T00:00:00Z}]\n", 1)
	cfg = strings.Replace(cfg, "  other:\n    enabled: true\n", "  other:\n    enabled: true\n    http_tokens: [{id: t2, sha256: "+hashB+", created: 2026-01-01T00:00:00Z}]\n", 1)
	e.WriteConfig(cfg)
	srv := httptest.NewServer(nil)
	srv.Config.Handler = mcpserver.HTTPHandler(e.Svc(), e.RT.Loader, srv.Listener.Addr().String(), 20<<20)
	defer srv.Close()

	post := func(token, host, origin string) int {
		req, _ := http.NewRequest("POST", srv.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-06-18")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if host != "" {
			req.Host = host
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := post("", "", ""); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	if c := post("afa_wrong", "", ""); c != 401 {
		t.Fatalf("bad token: %d", c)
	}
	if c := post(tokA, "evil.example.com", ""); c != 403 {
		t.Fatalf("bad host: %d", c)
	}
	if c := post(tokA, "", "https://evil.example.com"); c != 403 {
		t.Fatalf("bad origin: %d", c)
	}
	if c := post(tokA, "", ""); c != 200 {
		t.Fatalf("good token: %d", c)
	}

	// Full MCP client over HTTP: each token maps to its own client policy.
	clientFor := func(tok string) *mcp.ClientSession {
		hc := &http.Client{Transport: bearer{tok}, Timeout: 10 * time.Second}
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "http-test", Version: "1"}, nil).Connect(context.Background(),
			&mcp.StreamableClientTransport{Endpoint: srv.URL, HTTPClient: hc}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cs.Close() })
		return cs
	}
	a, b := clientFor(tokA), clientFor(tokB)
	if r, out := call(t, a, "read_file", map[string]any{"path": e.P("work/a.txt")}); r.IsError {
		t.Fatalf("http a: %v", out)
	}
	if _, out := call(t, b, "read_file", map[string]any{"path": e.P("work/a.txt")}); errCode(out) != "NO_MATCHING_RULE" {
		t.Fatalf("http b: %v", out)
	}
	// Revoking a token takes effect immediately.
	e.WriteConfig(testenv.Standard)
	if c := post(tokA, "", ""); c != 401 {
		t.Fatalf("revoked token: %d", c)
	}
}

type bearer struct{ tok string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.tok)
	return http.DefaultTransport.RoundTrip(r)
}

func TestHTTPRefusesNonLoopback(t *testing.T) {
	for _, a := range []string{"0.0.0.0:8765", "192.168.1.5:8765", "[::]:8765", "example.com:80"} {
		if err := mcpserver.CheckLoopback(a); err == nil {
			t.Errorf("%s accepted", a)
		}
	}
	if err := mcpserver.CheckLoopback("127.0.0.1:0"); err != nil {
		t.Error(err)
	}
	_ = config.Default()
}

// TestMCPToolAnnotationsAreComplete checks what clients actually receive:
// every tool declares all four behaviour hints as explicit booleans
// (directories such as OpenAI's reject tools with a missing hint), and the
// hints are consistent with each other.
func TestMCPToolAnnotationsAreComplete(t *testing.T) {
	e := setup(t)
	cs := connect(t, e, "rw")
	lt, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	readOnly := map[string]bool{"list_directory": true, "read_file": true, "read_multiple_files": true, "search_files": true,
		"search_content": true, "get_file_info": true, "get_file_hash": true, "get_permissions": true, "check_access": true,
		"get_audit_summary": true}
	destructive := map[string]bool{"write_file": true, "edit_file": true, "copy_file": true, "move_file": true,
		"rename_file": true, "delete_file": true}
	for _, tl := range lt.Tools {
		raw, _ := json.Marshal(tl.Annotations)
		var a map[string]any
		_ = json.Unmarshal(raw, &a)
		for _, k := range []string{"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"} {
			if _, ok := a[k].(bool); !ok {
				t.Errorf("%s: %s is %v, want an explicit boolean", tl.Name, k, a[k])
			}
		}
		if a["readOnlyHint"] != readOnly[tl.Name] {
			t.Errorf("%s: readOnlyHint=%v", tl.Name, a["readOnlyHint"])
		}
		if a["destructiveHint"] != destructive[tl.Name] {
			t.Errorf("%s: destructiveHint=%v", tl.Name, a["destructiveHint"])
		}
		if a["readOnlyHint"] == true && a["destructiveHint"] == true {
			t.Errorf("%s: read-only tool marked destructive", tl.Name)
		}
		if a["openWorldHint"] != false {
			t.Errorf("%s: openWorldHint must be false (no network access)", tl.Name)
		}
		if tl.Annotations.Title == "" {
			t.Errorf("%s: missing title", tl.Name)
		}
	}
}
