# files-mcp

[![ci](https://github.com/mborchuk/ai-filesystem-access/actions/workflows/ci.yml/badge.svg)](https://github.com/mborchuk/ai-filesystem-access/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/mborchuk/ai-filesystem-access.svg)](https://pkg.go.dev/github.com/mborchuk/ai-filesystem-access)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**ai-filesystem-access** provides `files-mcp`: policy-controlled local filesystem access for AI assistants, over the Model
Context Protocol (MCP). One filesystem engine, one authorization model, many
AI clients — Claude Desktop, Claude Code, Kiro IDE/CLI, Codex and any other
MCP client.

It is **not** a thin wrapper around filesystem calls. Every request goes
through a central, default-deny authorization engine with per-client,
per-directory, per-operation rules, physical path resolution (no string-prefix
checks), symlink/hard-link/TOCTOU protection, sensitive-file protection,
out-of-band human approvals for destructive operations, and a structured
audit log. It never executes code.

## Quick start

Install with Go 1.27+ (puts `files-mcp` in `$(go env GOPATH)/bin`):

```bash
go install github.com/mborchuk/ai-filesystem-access/cmd/files-mcp@latest
```

Or build from source:

```bash
git clone https://github.com/mborchuk/ai-filesystem-access.git && cd ai-filesystem-access
make build && sudo install -m 0755 bin/files-mcp /usr/local/bin/
```

Then:

```bash
files-mcp init
files-mcp clients add claude-desktop
files-mcp permissions grant --client claude-desktop --path ~/Work --access read_write
files-mcp setup claude-desktop --apply      # backup + preview + confirm; then restart Claude Desktop
```

Then ask the assistant to "call get_permissions" to see what it may do.

## Install in your AI client

Every client follows the same three steps:

1. Create a files-mcp client identity: `files-mcp clients add <id>`
2. Grant it directories: `files-mcp permissions grant --client <id> --path <dir> --access <profile>`
3. Register the server in the AI client so it runs `files-mcp serve --client <id>`

`files-mcp setup <platform>` prints the exact command or config entry for your
machine, using the absolute path of the installed binary. The examples below
assume `/usr/local/bin/files-mcp`. Use a different `<id>` per client if you
want different permissions for each.

### Claude Desktop (macOS, Windows)

```bash
files-mcp clients add claude-desktop
files-mcp permissions grant --client claude-desktop --path ~/Work --access read_write
files-mcp setup claude-desktop --apply    # backs up, previews, asks before writing
```

Or add it by hand (Settings → Developer → Edit Config). The file is
`~/Library/Application Support/Claude/claude_desktop_config.json` on macOS and
`%APPDATA%\Claude\claude_desktop_config.json` on Windows:

```json
{
  "mcpServers": {
    "files": {
      "command": "/usr/local/bin/files-mcp",
      "args": ["serve", "--client", "claude-desktop"]
    }
  }
}
```

Fully quit and restart Claude Desktop. Undo with `files-mcp setup claude-desktop --rollback`.

### Claude Code (CLI)

```bash
files-mcp clients add claude-code
files-mcp permissions grant --client claude-code --path ~/Work --access read_write
claude mcp add --scope user files -- /usr/local/bin/files-mcp serve --client claude-code
claude mcp get files                      # check it's registered
```

Use `--scope project` to write a `.mcp.json` into the current project instead.
Remove with `claude mcp remove files --scope user`.

### Kiro IDE

```bash
files-mcp clients add kiro
files-mcp permissions grant --client kiro --path ~/Work/project-a --access read_write_no_delete
files-mcp setup kiro --apply              # edits ~/.kiro/settings/mcp.json with a backup
```

Or edit `~/.kiro/settings/mcp.json` (all workspaces) or
`<workspace>/.kiro/settings/mcp.json` (one workspace), from the command
palette with "Kiro: Open user MCP config (JSON)":

```json
{
  "mcpServers": {
    "files": {
      "command": "/usr/local/bin/files-mcp",
      "args": ["serve", "--client", "kiro"],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

Leave `autoApprove` empty unless you are happy for write and delete tools to
run without Kiro asking you first.

### Kiro CLI

```bash
files-mcp clients add kiro-cli
files-mcp permissions grant --client kiro-cli --path ~/Work/project-a --access read_only
kiro-cli mcp add --name files --scope global --command /usr/local/bin/files-mcp \
  --args serve --args --client --args kiro-cli
```

`--scope global` writes `~/.kiro/settings/mcp.json`, which Kiro IDE also
reads. To give the CLI its own permissions, use `--scope workspace` or
`--agent <name>` instead. For non-interactive runs, trust only this server's
tools: `kiro-cli chat --no-interactive --trust-tools=@files "…"`.

### OpenAI Codex (CLI and IDE extension)

```bash
files-mcp clients add codex
files-mcp permissions grant --client codex --path ~/Work/project-a --access read_only
codex mcp add files -- /usr/local/bin/files-mcp serve --client codex
codex mcp get files                       # check it's registered
```

This writes the following to `~/.codex/config.toml`, which the CLI and the IDE
extension share:

```toml
[mcp_servers.files]
command = "/usr/local/bin/files-mcp"
args = ["serve", "--client", "codex"]
```

### Other MCP clients (stdio)

Most clients accept the same JSON shape as Claude Desktop. Point `command`
at the binary and set `args` to `["serve", "--client", "<id>"]`. Run
`files-mcp setup generic` to print it.

### Clients that only support HTTP

```bash
files-mcp clients add my-tool
files-mcp permissions grant --client my-tool --path ~/Work/shared --access read_only
files-mcp clients token-create my-tool    # prints the token once
files-mcp serve --transport http --listen 127.0.0.1:8765
```

Configure the client with URL `http://127.0.0.1:8765/` and the header
`Authorization: Bearer <token>`. It only listens on the local machine.

### ChatGPT (web/desktop connectors): not supported

ChatGPT connectors need a public HTTPS server with OAuth and cannot start a
local server. files-mcp deliberately offers neither. Use Codex instead.

### Notes for every client

- If the config file isn't in the default location, add
  `"--config", "/path/to/config.yaml"` to `args`, or set `FILES_MCP_CONFIG`
  in the server's environment.
- `CLIENT_UNKNOWN` on every call means the `--client` id has no entry: run
  `files-mcp clients add <id>`.
- Run `files-mcp doctor` to check the setup, and `files-mcp audit list` to see
  what each client did.
- Tested status per platform is in [PLATFORMS.md](PLATFORMS.md).

## Permission profiles

`read_only` · `read_write_no_delete` · `read_write` · `custom` (operation list)
· `full_access` (explicit, never default) · `deny`. Deny rules always win;
otherwise the most specific rule applies; no rule means deny. Details:
[PERMISSIONS.md](PERMISSIONS.md).

```yaml
clients:
  claude-desktop:
    enabled: true
    directories:
      - {path: "~/Work", access: read_write}
      - {path: "~/Work/secrets", access: deny}
      - {path: "~/Documents", access: read_only}
  kiro:
    enabled: true
    directories:
      - {path: "~/Work/project-a", access: read_write_no_delete}
```

## Tools

Read: `list_directory`, `read_file`, `read_multiple_files`, `search_files`,
`search_content`, `get_file_info`, `get_file_hash`, `get_permissions`,
`check_access`. Write: `create_file`, `write_file`, `edit_file`,
`create_directory`, `copy_file`, `move_file`, `rename_file`, `delete_file`.
Self-service: `request_permission`, `get_audit_summary`.
Reference: [MCP_TOOLS.md](MCP_TOOLS.md).

## Documentation

| | |
|---|---|
| [INSTALLATION.md](INSTALLATION.md) | Install, configure clients, troubleshoot |
| [PLATFORMS.md](PLATFORMS.md) | Compatibility matrix with test evidence |
| [PERMISSIONS.md](PERMISSIONS.md) | Profiles, operations, precedence, approvals |
| [CONFIGURATION.md](CONFIGURATION.md) | Full configuration reference, backups |
| [SECURITY.md](SECURITY.md) | Threat model, controls, **known limitations** |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components and request lifecycle |
| [MCP_TOOLS.md](MCP_TOOLS.md) | Tools, schemas, error codes |
| [DEVELOPMENT.md](DEVELOPMENT.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CHANGELOG.md](CHANGELOG.md) | |
| [docs/adr/](docs/adr/) | Architecture decision records |

## Important limitation

files-mcp governs access **through MCP only**. Agents that also have their own
shell or file tools (Claude Code, Codex, Kiro) can bypass it as the same OS
user; restrict those tools in the agent's own settings. See SECURITY.md.

## Contributing and security

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Report
vulnerabilities privately via
[GitHub security advisories](https://github.com/mborchuk/ai-filesystem-access/security/advisories/new),
not as public issues.

## Status

Version 0.1.0 — first release. The test suite runs in CI on Linux, macOS and
Windows. Not yet recommended as the sole control for production use; see
SECURITY.md and CHANGELOG.md.
