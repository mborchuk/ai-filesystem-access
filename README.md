# ai-filesystem-access

[![ci](https://github.com/mborchuk/ai-filesystem-access/actions/workflows/ci.yml/badge.svg)](https://github.com/mborchuk/ai-filesystem-access/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/mborchuk/ai-filesystem-access.svg)](https://pkg.go.dev/github.com/mborchuk/ai-filesystem-access)
[![Release](https://img.shields.io/github/v/release/mborchuk/ai-filesystem-access)](https://github.com/mborchuk/ai-filesystem-access/releases/latest)
[![Go version](https://img.shields.io/github/go-mod/go-version/mborchuk/ai-filesystem-access)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![M8ven Score](https://m8ven.ai/badge/mcp/mborchuk/ai-filesystem-access)](https://m8ven.ai/mcp/mborchuk/ai-filesystem-access?s=readme)
[![Glama score](https://glama.ai/mcp/servers/mborchuk/ai-filesystem-access/badges/score.svg)](https://glama.ai/mcp/servers/mborchuk/ai-filesystem-access)

**Let an AI assistant work in the folders you choose, without giving it your whole disk.**

A local MCP server for Claude Desktop, Claude Code, Codex, Kiro and other MCP clients.
You decide what each app may read or change, and everything else is refused.

![An AI assistant asks to read an invoice. The server refuses until the user answers "once" in a terminal, then the assistant reads the file and gives the total.](docs/demo/demo.gif)

*Ask mode: the assistant needs a file that no rule covers, and you decide. It is off
by default; turn it on per client with `ai-filesystem-access clients ask <id> on`.*

- **Separate rules for each app.** For example, Claude can edit `~/Work` while Kiro only
  reads one project.
- **Secrets stay closed.** `.env` files, SSH keys, cloud credentials and browser data are
  refused, even inside a folder you allowed, unless you allow them by name.
- **Access that ends by itself.** Allow a folder for 30 minutes and, if you
  like, for at most 20 changes.
- **You can see what happened.** An audit log on your computer records what each app
  read, changed and was refused, without file contents.

It runs on macOS, Linux and Windows as one program, and never runs commands for the assistant.

> [!IMPORTANT]
> It controls access through MCP only. Claude Code, Codex and Kiro also have their own
> file and shell tools, which you restrict in their settings. See
> [Important limitation](#important-limitation).

## Quick start

**Claude Desktop, one click** (0.4.0 and newer): download the `.mcpb` file from the
[latest release](https://github.com/mborchuk/ai-filesystem-access/releases/latest),
open it, and choose your folders. Details:
[INSTALLATION.md](INSTALLATION.md#one-click-install-for-claude-desktop-040-and-newer).

**Everything else**, including approvals and ask mode:

On macOS and Linux, with [Homebrew](https://brew.sh):

```bash
brew install mborchuk/tap/ai-filesystem-access
```

Or download a prebuilt binary for macOS, Linux or Windows from the
[latest release](https://github.com/mborchuk/ai-filesystem-access/releases/latest);
[INSTALLATION.md](INSTALLATION.md#option-a--prebuilt-binary-recommended-no-go-needed)
has the commands with checksum checks.

Or install with Go 1.27.5+ (puts `ai-filesystem-access` in `$(go env GOPATH)/bin`):

```bash
go install github.com/mborchuk/ai-filesystem-access/cmd/ai-filesystem-access@latest
```

Or build from source:

```bash
git clone https://github.com/mborchuk/ai-filesystem-access.git && cd ai-filesystem-access
make build && sudo install -m 0755 bin/ai-filesystem-access /usr/local/bin/
```

Then:

```bash
ai-filesystem-access init
ai-filesystem-access clients add claude-desktop
ai-filesystem-access permissions grant --client claude-desktop --path ~/Work --access read_write
ai-filesystem-access setup claude-desktop --apply      # backup + preview + confirm; then restart Claude Desktop
```

Then ask the assistant to "call get_permissions" to see what it may do.

## How it compares with the official filesystem server

The [official filesystem server](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem)
is a good choice if you need a few allowed folders and nothing more. Both servers limit
access to the folders you choose, support read-only folders and refuse symlinks that lead
outside them.

| | ai-filesystem-access | Official server |
|---|---|---|
| Rules | One configuration with rules for each app and folder | Folders passed to each server you start |
| Files with secrets | Refused by default, also inside allowed folders | No special handling described |
| A file outside the allowed folders | Refused, or you are asked (ask mode) | Refused |
| Access with a time or change limit | Yes | Not described |
| Audit log | Yes | Not described |
| Deleting | Asks before deleting a folder with its contents and before bulk changes; can ask for every delete | Asks before every delete |
| Where you approve | In your terminal, outside the AI app | In the AI app, if it supports such questions |
| Install | Homebrew, binary, Go or one-click file for Claude Desktop | npx or Docker |

Based on the official server's README on 30 December 2026.

## How it protects your files

Every request goes through one default-deny authorization engine with rules per client,
directory and operation. It checks the real path on disk instead of comparing text,
defends against symlink, hard-link and file-swap (TOCTOU) attacks, and records the
decision in a structured audit log. The threat model and the known limitations are in
[SECURITY.md](SECURITY.md).

## Install in your AI client

Every client follows the same three steps:

1. Create a ai-filesystem-access client identity: `ai-filesystem-access clients add <id>`
2. Grant it directories: `ai-filesystem-access permissions grant --client <id> --path <dir> --access <profile>`
3. Register the server in the AI client so it runs `ai-filesystem-access serve --client <id>`

`ai-filesystem-access setup <platform>` prints the exact command or config entry for your
machine, using the absolute path of the installed binary. The examples below
assume `/usr/local/bin/ai-filesystem-access`. Use a different `<id>` per client if you
want different permissions for each.

### Claude Desktop (macOS, Windows, Linux)

```bash
ai-filesystem-access clients add claude-desktop
ai-filesystem-access permissions grant --client claude-desktop --path ~/Work --access read_write
ai-filesystem-access setup claude-desktop --apply    # backs up, previews, asks before writing
```

Or add it by hand (Settings → Developer → Edit Config). The file is:

| OS | Config file |
|---|---|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` (`$XDG_CONFIG_HOME/Claude/` if set) |

On Linux, Claude Desktop is a beta for Debian-based distributions (Ubuntu
22.04+, Debian 12+, x86_64 and arm64), installed from Anthropic's apt
repository — see [Claude Desktop on Linux](https://code.claude.com/docs/en/desktop-linux).
On other distributions, use Claude Code instead.

```json
{
  "mcpServers": {
    "files": {
      "command": "/usr/local/bin/ai-filesystem-access",
      "args": ["serve", "--client", "claude-desktop"]
    }
  }
}
```

Fully quit and restart Claude Desktop. Undo with `ai-filesystem-access setup claude-desktop --rollback`.

### Claude Code (CLI)

```bash
ai-filesystem-access clients add claude-code
ai-filesystem-access permissions grant --client claude-code --path ~/Work --access read_write
claude mcp add --scope user files -- /usr/local/bin/ai-filesystem-access serve --client claude-code
claude mcp get files                      # check it's registered
```

Use `--scope project` to write a `.mcp.json` into the current project instead.
Remove with `claude mcp remove files --scope user`.

Or install the [plugin](plugins/ai-filesystem-access/README.md), which adds the server
and a skill that explains refusals and approvals. It is a separate client,
`claude-plugin`, and starts the `ai-filesystem-access` on your `PATH`:

```bash
ai-filesystem-access clients add claude-plugin
ai-filesystem-access permissions grant --client claude-plugin --path ~/Work --access read_only
claude plugin marketplace add mborchuk/ai-filesystem-access
claude plugin install ai-filesystem-access@mborchuk
```

Use one of the two, not both, or Claude sees the tools twice.

### Kiro IDE

```bash
ai-filesystem-access clients add kiro
ai-filesystem-access permissions grant --client kiro --path ~/Work/project-a --access read_write_no_delete
ai-filesystem-access setup kiro --apply              # edits ~/.kiro/settings/mcp.json with a backup
```

Or edit `~/.kiro/settings/mcp.json` (all workspaces) or
`<workspace>/.kiro/settings/mcp.json` (one workspace), from the command
palette with "Kiro: Open user MCP config (JSON)":

```json
{
  "mcpServers": {
    "files": {
      "command": "/usr/local/bin/ai-filesystem-access",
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
ai-filesystem-access clients add kiro-cli
ai-filesystem-access permissions grant --client kiro-cli --path ~/Work/project-a --access read_only
kiro-cli mcp add --name files --scope global --command /usr/local/bin/ai-filesystem-access \
  --args serve --args --client --args kiro-cli
```

`--scope global` writes `~/.kiro/settings/mcp.json`, which Kiro IDE also
reads. To give the CLI its own permissions, use `--scope workspace` or
`--agent <name>` instead. For non-interactive runs, trust only this server's
tools: `kiro-cli chat --no-interactive --trust-tools=@files "…"`.

### OpenAI Codex (ChatGPT desktop app, CLI and IDE extension)

```bash
ai-filesystem-access clients add codex
ai-filesystem-access permissions grant --client codex --path ~/Work/project-a --access read_only
codex mcp add ai-filesystem -- /usr/local/bin/ai-filesystem-access serve --client codex
codex mcp get ai-filesystem               # check it's registered
```

This writes the following to `~/.codex/config.toml`, which Codex in the
ChatGPT desktop app, the CLI and the IDE extension share:

```toml
[mcp_servers.ai-filesystem]
command = "/usr/local/bin/ai-filesystem-access"
args = ["serve", "--client", "codex"]
```

In the ChatGPT desktop app you can add it by hand instead, under **Plugins > MCPs**:
type `STDIO`, the command above, and `serve`, `--client` and `codex` as three separate
arguments. Quit and reopen the app, then start a chat under **Codex**.

Don't name it `files`: ChatGPT has its own tool with that name and may use it instead.
If you added it as `files` before, run `codex mcp remove files` and add it again.

### Cursor, VS Code, Windsurf and Gemini CLI

For Cursor (use `windsurf` or `gemini-cli` for the others):

```bash
ai-filesystem-access clients add cursor
ai-filesystem-access permissions grant --client cursor --path ~/Work/project-a --access read_only
ai-filesystem-access setup cursor --apply            # edits ~/.cursor/mcp.json with a backup
```

`ai-filesystem-access setup vscode` prints a `code --add-mcp` command instead. These
follow each app's documentation and have not been tried in the apps yet; see
[PLATFORMS.md](PLATFORMS.md).

### Other MCP clients (stdio)

Most clients accept the same JSON shape as Claude Desktop. Point `command`
at the binary and set `args` to `["serve", "--client", "<id>"]`. Run
`ai-filesystem-access setup generic` to print it.

### Clients that only support HTTP

```bash
ai-filesystem-access clients add my-tool
ai-filesystem-access permissions grant --client my-tool --path ~/Work/shared --access read_only
ai-filesystem-access clients token-create my-tool    # prints the token once
ai-filesystem-access serve --transport http --listen 127.0.0.1:8765
```

Configure the client with URL `http://127.0.0.1:8765/` and the header
`Authorization: Bearer <token>`. It only listens on the local machine.

### ChatGPT: only through Codex in the desktop app

Codex is part of the ChatGPT desktop app, and it works there: follow the Codex steps
above. An ordinary ChatGPT chat in the same app did not offer the server when we tried.
ChatGPT in the browser cannot start a local server, and ai-filesystem-access
deliberately has no public endpoint. See [PLATFORMS.md](PLATFORMS.md).

### Notes for every client

- If the config file isn't in the default location, add
  `"--config", "/path/to/config.yaml"` to `args`, or set `AI_FILESYSTEM_ACCESS_CONFIG`
  in the server's environment.
- `CLIENT_UNKNOWN` on every call means the `--client` id has no entry: run
  `ai-filesystem-access clients add <id>`.
- Run `ai-filesystem-access doctor` to check the setup, and `ai-filesystem-access audit list` to see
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

Ready-made rules for one folder, `documents`, `coding` or `add-only`:

```bash
ai-filesystem-access permissions preset coding --client kiro --path ~/Work/project-a
```

Access that ends by itself, here after 30 minutes:

```bash
ai-filesystem-access permissions grant --client kiro --path ~/Work/project-a --access read_only --for 30m
```

With write access, add `--max-changes 20` to stop after 20 changed, created, moved or
deleted files. After that, the client can only read there until you allow more.

### See what was used, and what was refused

```bash
ai-filesystem-access audit summary
```

`ai-filesystem-access permissions suggest` lists folders that a client kept asking for
and prints the command that would allow each one. It changes nothing.

### Let the client ask for other files

Paths without a rule are denied. To be asked for approval instead, turn on ask
mode for a client:

```bash
ai-filesystem-access clients ask claude-desktop on
```

Then answer requests in a terminal (`once`, `temp`, `always`, `deny`):

```bash
ai-filesystem-access approvals watch
```

Each approval covers one path and is temporary unless you choose `always`.
`deny` rules and sensitive files stay blocked. See
[Ask mode](PERMISSIONS.md#ask-mode).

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
| [PRIVACY.md](PRIVACY.md) | What is read, stored and deleted |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components and request lifecycle |
| [MCP_TOOLS.md](MCP_TOOLS.md) | Tools, schemas, error codes |
| [DEVELOPMENT.md](DEVELOPMENT.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CHANGELOG.md](CHANGELOG.md) | |
| [docs/adr/](docs/adr/) | Architecture decision records |

## Important limitation

ai-filesystem-access governs access **through MCP only**. Agents that also have their own
shell or file tools (Claude Code, Codex, Kiro) can bypass it as the same OS
user; restrict those tools in the agent's own settings. See SECURITY.md.

## Contributing and security

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Report
vulnerabilities privately via
[GitHub security advisories](https://github.com/mborchuk/ai-filesystem-access/security/advisories/new),
not as public issues.

## Status

Version 0.6.0. The test suite runs in CI on Linux, macOS and
Windows. Not yet recommended as the sole control for production use; see
SECURITY.md and CHANGELOG.md.
