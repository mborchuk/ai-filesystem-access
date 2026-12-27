package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/mcpserver"
	"github.com/mborchuk/ai-filesystem-access/internal/platform"
)

// doctor performs read-only diagnostics. It never modifies anything.
func (a *App) doctor(args []string) error {
	fs, cfgPath := a.flags("doctor")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	loc, err := a.locations(*cfgPath)
	if err != nil {
		return err
	}
	failures := 0
	ok := func(f string, x ...any) { fmt.Fprintf(a.Out, "  [ok]   "+f+"\n", x...) }
	warn := func(f string, x ...any) { fmt.Fprintf(a.Out, "  [warn] "+f+"\n", x...) }
	fail := func(f string, x ...any) { failures++; fmt.Fprintf(a.Out, "  [FAIL] "+f+"\n", x...) }

	fmt.Fprintf(a.Out, "ai-filesystem-access %s (%s/%s)\n\nConfiguration\n", mcpserver.Version, runtime.GOOS, runtime.GOARCH)
	if loc.Legacy {
		warn("%s", legacyNote)
	}
	cfg, err := a.load(loc)
	switch {
	case err != nil:
		fail("%v", err)
	default:
		ok("%s is valid", loc.ConfigFile)
		if err := config.CheckFilePermissions(loc.ConfigFile); err != nil {
			fail("%v", err)
		} else if runtime.GOOS == "windows" {
			warn("file ownership/ACL checks are not implemented on Windows; restrict %s to your account", loc.ConfigDir)
		} else {
			ok("configuration file and directory are private to the current user")
		}
		for _, w := range warnings(cfg) {
			warn("%s", w)
		}
	}

	fmt.Fprintln(a.Out, "\nState")
	for _, d := range []string{mcpserver.AuditDir(loc), mcpserver.ApprovalsDir(loc)} {
		if fi, err := os.Stat(d); err != nil {
			warn("%s does not exist yet (created on first server start)", d)
		} else if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			warn("%s is accessible by other users (mode %v)", d, fi.Mode().Perm())
		} else {
			ok("%s", d)
		}
	}

	if cfg != nil {
		fmt.Fprintln(a.Out, "\nClients")
		if len(cfg.Clients) == 0 {
			warn("no clients configured (ai-filesystem-access clients add <id>)")
		}
		for _, id := range sortedClients(cfg) {
			c := cfg.Clients[id]
			if !c.Enabled {
				warn("%s: disabled", id)
				continue
			}
			if len(c.Directories) == 0 && !c.AskForAccess {
				warn("%s: enabled but has no rules (everything denied)", id)
				continue
			}
			allowed := 0
			for _, r := range c.Directories {
				if r.Access != config.AccessDeny {
					allowed++
				}
			}
			ok("%s: %d rule(s), %d granting access; other paths: %s", id, len(c.Directories), allowed, otherPaths(c))
		}
	}

	fmt.Fprintln(a.Out, "\nPlatforms (read-only inspection)")
	for _, p := range platform.All() {
		switch p.ID {
		case "claude-code":
			a.toolStatus(ok, warn, "claude", p.Name)
		case "kiro-cli":
			a.toolStatus(ok, warn, "kiro-cli", p.Name)
		case "codex":
			a.toolStatus(ok, warn, "codex", p.Name)
		case "vscode":
			if _, err := exec.LookPath("code"); err == nil {
				a.toolStatus(ok, warn, "code", p.Name)
			}
		}
		if p.ConfigFile == nil || p.ID == "generic" {
			continue
		}
		f, err := p.ConfigFile()
		if err != nil {
			continue
		}
		data, err := os.ReadFile(f)
		if errors.Is(err, os.ErrNotExist) {
			if _, err := os.Stat(filepath.Dir(f)); err != nil && slices.Contains([]string{"cursor", "windsurf", "gemini-cli"}, p.ID) {
				continue // the app is not installed
			}
			warn("%s: %s not found", p.Name, f)
			continue
		}
		if err != nil {
			warn("%s: cannot read %s: %v", p.Name, f, err)
			continue
		}
		if strings.Contains(string(data), "ai-filesystem-access") || strings.Contains(string(data), "files-mcp") {
			ok("%s: %s references ai-filesystem-access", p.Name, f)
		} else {
			warn("%s: %s exists but has no ai-filesystem-access server (ai-filesystem-access setup %s)", p.Name, f, p.ID)
		}
	}
	if exe, err := os.Executable(); err == nil {
		exe, _ = filepath.EvalSymlinks(exe)
		fmt.Fprintf(a.Out, "\nBinary: %s\n", exe)
	}
	if failures > 0 {
		return fmt.Errorf("%d check(s) failed", failures)
	}
	return nil
}

func (a *App) toolStatus(ok, warn func(string, ...any), bin, name string) {
	if p, err := exec.LookPath(bin); err == nil {
		ok("%s: %s found", name, p)
	} else {
		warn("%s: %s not found on PATH", name, bin)
	}
}
