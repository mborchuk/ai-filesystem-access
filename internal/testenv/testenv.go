// Package testenv builds isolated, synthetic filesystem environments for
// tests. Everything lives under t.TempDir(); no test touches real user data.
package testenv

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/fsops"
	"github.com/mborchuk/ai-filesystem-access/internal/mcpserver"
)

// Env is a test environment.
type Env struct {
	T    testing.TB
	Root string // real (symlink-free) temp root
	Loc  config.Locations
	RT   *mcpserver.Runtime
	Ctx  context.Context
}

// New creates an environment. cfgYAML may reference {{ROOT}}.
func New(t testing.TB, cfgYAML string) *Env {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &Env{T: t, Root: root, Ctx: context.Background()}
	cfgDir := filepath.Join(root, "ai-filesystem-access-config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.Loc = config.Locations{ConfigFile: filepath.Join(cfgDir, "config.yaml"), ConfigDir: cfgDir, StateDir: filepath.Join(cfgDir, "state")}
	e.WriteConfig(cfgYAML)
	rt, err := mcpserver.NewRuntime(e.Loc)
	if err != nil {
		t.Fatalf("runtime: %v", err)
	}
	t.Cleanup(func() { rt.Audit.Close() })
	e.RT = rt
	return e
}

// WriteConfig replaces the configuration file (bumping mtime so reloads happen).
func (e *Env) WriteConfig(cfgYAML string) {
	e.T.Helper()
	// Forward slashes keep Windows paths valid inside double-quoted YAML.
	data := strings.ReplaceAll(cfgYAML, "{{ROOT}}", filepath.ToSlash(e.Root))
	if err := os.WriteFile(e.Loc.ConfigFile, []byte(data), 0o600); err != nil {
		e.T.Fatal(err)
	}
	// Ensure a distinct mtime even on coarse-timestamp filesystems.
	if fi, err := os.Stat(e.Loc.ConfigFile); err == nil {
		mt := fi.ModTime()
		if e.RT != nil {
			mt = mt.Add(1e9)
		}
		_ = os.Chtimes(e.Loc.ConfigFile, mt, mt)
	}
}

// Svc returns the filesystem service.
func (e *Env) Svc() *fsops.Service { return e.RT.Service }

// C returns a caller for client id.
func (e *Env) C(id string) fsops.Caller { return fsops.Caller{ClientID: id, Transport: "test"} }

// P joins path elements under Root.
func (e *Env) P(elems ...string) string { return filepath.Join(append([]string{e.Root}, elems...)...) }

// File creates a file with content (and parents).
func (e *Env) File(rel, content string) string {
	e.T.Helper()
	p := e.P(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		e.T.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		e.T.Fatal(err)
	}
	return p
}

// Dir creates a directory.
func (e *Env) Dir(rel string) string {
	e.T.Helper()
	p := e.P(rel)
	if err := os.MkdirAll(p, 0o755); err != nil {
		e.T.Fatal(err)
	}
	return p
}

// Symlink creates a symlink at rel pointing to target (verbatim).
func (e *Env) Symlink(target, rel string) string {
	e.T.Helper()
	p := e.P(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		e.T.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		e.T.Skipf("symlinks unavailable: %v", err)
	}
	return p
}

// Code returns the structured error code of err ("" for nil).
func Code(err error) string {
	if err == nil {
		return ""
	}
	return fsops.AsError(err).Code
}

// Standard is a typical multi-client configuration used across tests.
const Standard = `version: 1
defaults: {access: deny}
approvals: {required_for: [recursive_delete, bulk]}
limits: {bulk_threshold: 50}
clients:
  rw:
    enabled: true
    directories:
      - {path: "{{ROOT}}/work", access: read_write}
      - {path: "{{ROOT}}/work/private", access: deny}
      - {path: "{{ROOT}}/work/docs", access: read_only}
  ro:
    enabled: true
    directories:
      - {path: "{{ROOT}}/work", access: read_only}
  nodelete:
    enabled: true
    directories:
      - {path: "{{ROOT}}/work", access: read_write_no_delete}
  custom:
    enabled: true
    directories:
      - {path: "{{ROOT}}/work", access: custom, operations: [list, read, create_file]}
  secrets:
    enabled: true
    directories:
      - {path: "{{ROOT}}/work", access: read_write, allow_sensitive: [".env"]}
  disabled:
    enabled: false
    directories:
      - {path: "{{ROOT}}/work", access: read_write}
  other:
    enabled: true
    directories:
      - {path: "{{ROOT}}/other", access: read_write}
`
