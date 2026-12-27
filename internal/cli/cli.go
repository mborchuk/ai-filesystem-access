// Package cli implements the ai-filesystem-access command-line interface: the MCP
// server entry point and the trusted administration commands.
package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/mcpserver"
	"github.com/mborchuk/ai-filesystem-access/internal/policy"
)

// App holds I/O so commands are testable.
type App struct {
	In    io.Reader
	Out   io.Writer
	Err   io.Writer
	IsTTY func() bool
	// Executable returns the absolute path of this binary (for setup).
	Executable func() (string, error)
	reader     *bufio.Reader
	// pause waits before approvals watch looks for new requests again; it
	// returns false to stop. Tests replace it.
	pause func() bool
}

// NewApp returns an App wired to the process's standard streams.
func NewApp() *App {
	return &App{In: os.Stdin, Out: os.Stdout, Err: os.Stderr, IsTTY: stdinIsTerminal, Executable: os.Executable}
}

func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

const usage = `ai-filesystem-access — policy-controlled filesystem access for AI assistants (MCP server)

Usage:
  ai-filesystem-access serve --client <id> [--transport stdio|http] [--listen 127.0.0.1:8765]
  ai-filesystem-access serve --client <id> [--read-folders <dir>...] [--write-folders <dir>...]   (without a config.yaml)
  ai-filesystem-access init [--force]
  ai-filesystem-access config validate|show|path|backups|restore <backup-file>|migrate
  ai-filesystem-access clients list|add <id>|remove <id>|enable <id>|disable <id>
  ai-filesystem-access clients ask <id> on|off      (ask for approval on paths without a rule)
  ai-filesystem-access clients token-create <id> | token-revoke <id> <token-id>
  ai-filesystem-access permissions list [--client <id>]
  ai-filesystem-access permissions check --client <id> --path <p> --operation <op>
  ai-filesystem-access permissions grant --client <id> --path <p> --access <profile> [--operations a,b] [--allow-sensitive pat,...] [--require-approval t,...]
  ai-filesystem-access permissions grant ... --for 30m [--max-changes 20]      (ends by itself, at most 24h)
  ai-filesystem-access permissions presets | preset <name> --client <id> --path <dir>      (ready-made rules)
  ai-filesystem-access permissions suggest [--client <id>] [--since 720h] [--min 3]
  ai-filesystem-access permissions revoke --client <id> --path <p>
  ai-filesystem-access approvals watch [--client <id>]
  ai-filesystem-access approvals list | show <id> | deny <id> | purge
  ai-filesystem-access approvals approve <id> [--once | --for 2h | --always]
  ai-filesystem-access approvals grants [--client <id>] | revoke <grant-id> | revoke --all [--client <id>]
  ai-filesystem-access audit list [--client <id>] [--limit N] [--since 24h] [--denied] [--json]
  ai-filesystem-access audit summary [--client <id>] [--since 168h] [--limit 10] [--json]
  ai-filesystem-access setup <platform> [--name <server>] [--client <id>] [--apply [--replace]] [--rollback]
  ai-filesystem-access doctor
  ai-filesystem-access version

Every command accepts --config <path> (default: $AI_FILESYSTEM_ACCESS_CONFIG or the OS user config dir).
Platforms: claude-desktop, claude-code, kiro, kiro-cli, codex, cursor, vscode, windsurf, gemini-cli, generic.
Profiles: read_only, read_write_no_delete, read_write, custom, full_access, deny.
`

// Run executes the CLI and returns the process exit code.
func (a *App) Run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Err, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "serve":
		err = a.serve(args[1:])
	case "init":
		err = a.initCmd(args[1:])
	case "config":
		err = a.configCmd(args[1:])
	case "clients":
		err = a.clientsCmd(args[1:])
	case "permissions":
		err = a.permissionsCmd(args[1:])
	case "approvals":
		err = a.approvalsCmd(args[1:])
	case "audit":
		err = a.auditCmd(args[1:])
	case "setup":
		err = a.setupCmd(args[1:])
	case "doctor":
		err = a.doctor(args[1:])
	case "version", "--version":
		fmt.Fprintln(a.Out, "ai-filesystem-access", mcpserver.Version)
	case "help", "-h", "--help":
		fmt.Fprint(a.Out, usage)
	default:
		fmt.Fprintf(a.Err, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(a.Err, "error:", err)
		return 1
	}
	return 0
}

// flags creates a FlagSet with the common --config flag.
func (a *App) flags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.Err)
	cfg := fs.String("config", "", "configuration file path")
	return fs, cfg
}

// parse parses flags allowing positional args before flags.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func (a *App) locations(explicit string) (config.Locations, error) {
	return config.DefaultLocations(explicit)
}

func (a *App) load(loc config.Locations) (*config.Config, error) {
	cfg, err := config.Load(loc.ConfigFile, policy.OperationNames())
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no configuration at %s; run `ai-filesystem-access init`", loc.ConfigFile)
	}
	return cfg, err
}

func (a *App) save(loc config.Locations, cfg *config.Config) error {
	backup, err := config.Save(loc.ConfigFile, cfg, policy.OperationNames())
	if err != nil {
		return err
	}
	if backup != "" {
		fmt.Fprintf(a.Out, "Saved %s (previous version backed up to %s)\n", loc.ConfigFile, backup)
	} else {
		fmt.Fprintf(a.Out, "Saved %s\n", loc.ConfigFile)
	}
	return nil
}

// confirm asks for an explicit "yes" on an interactive terminal. Commands
// that increase an AI client's privileges require it and have no bypass
// flag, so a non-interactive agent cannot silently escalate itself.
func (a *App) confirm(prompt string) error {
	if !a.IsTTY() {
		return errors.New("this command increases an AI client's privileges and must be confirmed interactively in a terminal (stdin is not a TTY)")
	}
	fmt.Fprintf(a.Out, "%s\nType 'yes' to confirm: ", prompt)
	line, _ := a.readLine()
	if line != "yes" {
		return errors.New("not confirmed; nothing was changed")
	}
	return nil
}

func (a *App) readLine() (string, error) {
	if a.reader == nil {
		a.reader = bufio.NewReader(a.In)
	}
	line, err := a.reader.ReadString('\n')
	return strings.TrimSpace(line), err
}

func (a *App) serve(args []string) error {
	fs, cfgPath := a.flags("serve")
	client := fs.String("client", "", "client identity this server instance represents (required)")
	transport := fs.String("transport", "stdio", "stdio or http")
	listen := fs.String("listen", "127.0.0.1:8765", "loopback address for --transport http")
	args, folders, err := splitFolders(args)
	if err != nil {
		return err
	}
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if folders != nil && *transport != "stdio" {
		return errors.New(readFolders + " and " + writeFolders + " are only for the stdio transport")
	}
	loc, err := a.locations(*cfgPath)
	if err != nil {
		return err
	}
	if loc.Legacy {
		fmt.Fprintln(a.Err, "ai-filesystem-access:", legacyNote)
	}
	var fallback *config.Config
	if folders != nil {
		if fallback, err = config.FromFolders(*client, folders.read, folders.write, policy.OperationNames()); err != nil {
			return err
		}
		if _, err := os.Lstat(loc.ConfigFile); err == nil {
			fmt.Fprintf(a.Err, "ai-filesystem-access: using %s; the folders given on the command line are ignored\n", loc.ConfigFile)
		}
	}
	rt, err := mcpserver.NewRuntimeWithFallback(loc, fallback)
	if err != nil {
		return fmt.Errorf("cannot start: %w", err)
	}
	defer rt.Audit.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg, _ := rt.Loader.Get()
	switch *transport {
	case "stdio":
		if *client == "" {
			return errors.New("--client is required for stdio (e.g. --client claude-desktop)")
		}
		if !config.ClientIDPattern.MatchString(*client) {
			return errors.New("invalid --client id")
		}
		if _, ok := cfg.Clients[*client]; !ok {
			fmt.Fprintf(a.Err, "ai-filesystem-access: warning: client %q is not configured; every request will be denied. Run: ai-filesystem-access clients add %s\n", *client, *client)
		}
		srv := mcpserver.New(rt.Service, *client, "stdio")
		return srv.Run(ctx, &mcp.StdioTransport{})
	case "http":
		if *client != "" {
			return errors.New("--client is not used with --transport http; clients are identified by bearer token (ai-filesystem-access clients token-create <id>)")
		}
		maxBody := cfg.Limits.MaxWriteBytes*2 + (1 << 20)
		return mcpserver.ServeHTTP(ctx, rt.Service, rt.Loader, *listen, maxBody)
	}
	return fmt.Errorf("unknown transport %q", *transport)
}
