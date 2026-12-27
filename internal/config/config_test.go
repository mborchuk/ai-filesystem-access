package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var ops = []string{"list", "read", "search", "metadata", "create_file", "create_directory", "write", "edit", "copy", "move", "rename", "delete", "chmod"}

func TestValidationRejectsUnsafeOrAmbiguousConfig(t *testing.T) {
	cases := map[string]string{
		"default allow":      "version: 1\ndefaults: {access: read_only}\n",
		"unknown key":        "version: 1\nclients: {}\nallow_everything: true\n",
		"bad version":        "version: 2\n",
		"full without ack":   "version: 1\nclients:\n  c: {enabled: true, directories: [{path: /tmp, access: full_access}]}\n",
		"custom without ops": "version: 1\nclients:\n  c: {enabled: true, directories: [{path: /tmp, access: custom}]}\n",
		"ops without custom": "version: 1\nclients:\n  c: {enabled: true, directories: [{path: /tmp, access: read_only, operations: [read]}]}\n",
		"unknown op":         "version: 1\nclients:\n  c: {enabled: true, directories: [{path: /tmp, access: custom, operations: [execute]}]}\n",
		"relative path":      "version: 1\nclients:\n  c: {enabled: true, directories: [{path: tmp, access: read_only}]}\n",
		"duplicate rule":     "version: 1\nclients:\n  c: {enabled: true, directories: [{path: /tmp, access: read_only}, {path: /tmp/, access: read_write}]}\n",
		"bad client id":      "version: 1\nclients:\n  Bad/ID: {enabled: true, directories: []}\n",
		"bad profile":        "version: 1\nclients:\n  c: {enabled: true, directories: [{path: /tmp, access: admin}]}\n",
		"bad symlink policy": "version: 1\nsecurity: {symlinks: always}\n",
		"bad trigger":        "version: 1\napprovals: {required_for: [never]}\n",
		"absolute sens pat":  "version: 1\nsensitive: {patterns: [/etc]}\n",
		"sensitive on deny":  "version: 1\nclients:\n  c: {enabled: true, directories: [{path: /tmp, access: deny, allow_sensitive: [.env]}]}\n",
	}
	for name, y := range cases {
		if _, err := Parse([]byte(y), ops); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDefaultsAreSecure(t *testing.T) {
	c, err := Parse([]byte("version: 1\n"), ops)
	if err != nil {
		t.Fatal(err)
	}
	if c.Defaults.Access != AccessDeny || c.Security.Symlinks != SymlinksDeny || c.Security.HardLinks != HardLinksDeny {
		t.Fatalf("insecure defaults: %+v", c)
	}
	if !BoolOr(c.Audit.Enabled, false) || !BoolOr(c.Sensitive.UseDefaults, true) {
		t.Fatal("audit/sensitive defaults")
	}
}

func TestSaveBacksUpAndLoaderReloads(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "config.yaml")
	c := Default()
	c.Clients["x"] = &Client{Enabled: true, Directories: []DirRule{{Path: d, Access: AccessReadOnly}}}
	if _, err := Save(p, c, ops); err != nil {
		t.Fatal(err)
	}
	l := NewLoader(p, ops)
	got, err := l.Get()
	if err != nil || len(got.Clients) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	c.Clients["y"] = &Client{Enabled: true}
	b, err := Save(p, c, ops)
	if err != nil || b == "" {
		t.Fatalf("backup %q %v", b, err)
	}
	if old, _ := os.ReadFile(b); !strings.Contains(string(old), "\n  x:") || strings.Contains(string(old), "\n  y:") {
		t.Fatal("backup content wrong")
	}
	// Force mtime change for reload.
	fi, _ := os.Stat(p)
	os.Chtimes(p, fi.ModTime().Add(2e9), fi.ModTime().Add(2e9))
	got, err = l.Get()
	if err != nil || len(got.Clients) != 2 {
		t.Fatalf("reload: %v %v", got, err)
	}
	// Invalid edit => loader fails closed.
	os.WriteFile(p, []byte("version: 1\ndefaults: {access: read_write}\n"), 0o600)
	os.Chtimes(p, fi.ModTime().Add(4e9), fi.ModTime().Add(4e9))
	if _, err := l.Get(); err == nil {
		t.Fatal("invalid config accepted on reload")
	}
}

func TestExpandPath(t *testing.T) {
	h, _ := os.UserHomeDir()
	if p, _ := ExpandPath("~/x"); p != filepath.Join(h, "x") {
		t.Fatal(p)
	}
	if _, err := ExpandPath("$HOME/x"); err == nil {
		t.Fatal("env expansion should not happen")
	}
}

func TestExampleConfigsAreValid(t *testing.T) {
	files, _ := filepath.Glob("../../config/examples/*.yaml")
	if len(files) == 0 {
		t.Fatal("no examples found")
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(data, ops); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestLegacyLocationFallbackAndMigration(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", base) // Linux
	t.Setenv("HOME", base)            // macOS: ~/Library/Application Support
	t.Setenv("AppData", base)         // Windows
	t.Setenv(EnvConfig, "")
	t.Setenv(LegacyEnvConfig, "")
	t.Setenv(EnvState, "")
	t.Setenv(LegacyEnvState, "")
	cur, old, err := DefaultConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	// Nothing exists: the new location is used.
	loc, _ := DefaultLocations("")
	if loc.Legacy || loc.ConfigDir != cur {
		t.Fatalf("fresh install: %+v", loc)
	}
	// Only the legacy directory exists: it is used and flagged.
	os.MkdirAll(old, 0o700)
	os.WriteFile(filepath.Join(old, "config.yaml"), []byte("version: 1\n"), 0o600)
	loc, _ = DefaultLocations("")
	if !loc.Legacy || loc.ConfigDir != old {
		t.Fatalf("legacy install: %+v", loc)
	}
	// The legacy environment variable is honoured.
	t.Setenv(LegacyEnvConfig, filepath.Join(base, "x", "config.yaml"))
	if loc, _ = DefaultLocations(""); loc.ConfigFile != filepath.Join(base, "x", "config.yaml") {
		t.Fatalf("legacy env: %+v", loc)
	}
	t.Setenv(LegacyEnvConfig, "")
	// Migration moves the directory and then refuses to run again.
	if _, _, err := MigrateLegacyDir(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cur, "config.yaml")); err != nil {
		t.Fatal("not migrated")
	}
	if loc, _ = DefaultLocations(""); loc.Legacy || loc.ConfigDir != cur {
		t.Fatalf("after migration: %+v", loc)
	}
	if _, _, err := MigrateLegacyDir(); err == nil {
		t.Fatal("second migration should refuse")
	}
}

func TestAuditRequiredNeedsAudit(t *testing.T) {
	if _, err := Parse([]byte("version: 1\naudit: {enabled: false, required: true}\n"), nil); err == nil {
		t.Fatal("accepted without an audit log")
	}
	c, err := Parse([]byte("version: 1\naudit: {required: true}\n"), nil)
	if err != nil || !c.Audit.Required {
		t.Fatal(err)
	}
	// Older servers reject unknown keys: only write the setting when it is used.
	b, err := Default().Marshal()
	if err != nil || strings.Contains(string(b), "required:") {
		t.Fatalf("%v\n%s", err, b)
	}
}
