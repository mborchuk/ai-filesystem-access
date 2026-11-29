package integration

import (
	"context"
	"encoding/json"
	"os"
	"testing"
)

// TestToolSchemasSnapshot keeps docs/mcp-tools.schema.json in sync with the
// code. Regenerate with: UPDATE_SCHEMAS=1 go test ./tests/integration -run Snapshot
func TestToolSchemasSnapshot(t *testing.T) {
	e := setup(t)
	cs := connect(t, e, "rw")
	lt, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.MarshalIndent(lt.Tools, "", "  ")
	got = append(got, '\n')
	const path = "../../docs/mcp-tools.schema.json"
	if os.Getenv("UPDATE_SCHEMAS") == "1" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with UPDATE_SCHEMAS=1)", err)
	}
	if string(want) != string(got) {
		t.Fatal("docs/mcp-tools.schema.json is stale; run: UPDATE_SCHEMAS=1 go test ./tests/integration -run Snapshot")
	}
}
