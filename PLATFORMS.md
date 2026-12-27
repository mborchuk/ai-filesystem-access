# Platform compatibility

ai-filesystem-access is a standard MCP server (official Go SDK v1.8.0; protocol versions
2024-11-05 through 2026-07-28; tools capability only). Integrations differ in
transport and in how the server is registered.

**Status legend:** **Tested** = an AI client connected, discovered the tools
and made allowed and denied calls, verified independently in the ai-filesystem-access
audit log. **Config verified** = the platform's own CLI parsed our
configuration, but no tool call was made. **Documented** = configuration based
on official docs, not exercised here. **Not supported** = no safe integration.

## Matrix (as of 2026-11-29, macOS 27.2 arm64)

| Platform | Transport | Status | Version | Evidence |
|---|---|---|---|---|
| Kiro CLI | stdio | **Tested** | kiro-cli 3.7.1 (clientInfo `kiro/0.66.127`) | Workspace `.kiro/settings/mcp.json`; `kiro-cli chat --no-interactive --trust-tools=@files`. get_permissions/list/read allowed; `.env` → `SENSITIVE_PATH`; denied dir → `DENIED_BY_RULE`; outside → `NO_MATCHING_RULE`; write on read_only → `OPERATION_NOT_PERMITTED`; file not created |
| Codex app | stdio | **Tested** | clientInfo `codex-mcp-client/0.171.0-alpha.13.2` | Loaded from `~/.codex/config.toml`; ran get_permissions, get_file_info, check_access, list_directory, search_files and read_file as client `codex`, recorded in the audit log |
| Codex CLI | stdio | **Tested** | codex-cli 0.180.0 (clientInfo `codex-mcp-client/0.180.0`) | 2026-12-25, macOS 27.3.1, server 0.4.1 from Homebrew. Loaded from `~/.codex/config.toml`; interactive session and `codex exec`. get_permissions, check_access and list_directory allowed; list_directory outside the allowed folders → `NO_MATCHING_RULE`; recorded in the audit log as client `codex` |
| Claude Code CLI | stdio | **Config verified** | Claude Code 2.1.331 | `claude mcp get files` recognized a project `.mcp.json` entry (status "pending approval"). No model run: the CLI's login had expired |
| Claude Code plugin | stdio | **Tested** | Claude Code 2.1.358 | 2026-12-26, macOS 27.3.1, server 0.4.1 from Homebrew, `claude -p --plugin-dir`. read_file allowed; `.env` → `SENSITIVE_PATH`; outside the allowed folder in ask mode → `APPROVAL_REQUIRED`; without setup → `CLIENT_UNKNOWN`; recorded in the audit log as client `claude-plugin`. Installed from the marketplace file in a separate profile. Cowork not tried |
| Generic MCP client | stdio | **Tested** | Go SDK v1.8.0 client | `tests/integration/e2e_test.go` launches the real binary; plus in-memory protocol tests |
| Generic MCP client | Streamable HTTP (loopback) | **Tested** | Go SDK v1.8.0 client | `TestHTTPTransportAuth`: token auth, per-token client isolation, Host/Origin checks, revocation |
| Claude desktop app | stdio | **Tested** (Code tab) | Claude 7.37095.0 (clientInfo `local-agent-mode-files/1.0.0`) | Server launched from `claude_desktop_config.json` as client `claude-desktop`; get_permissions and check_access (allowed and denied) from the app's Code tab, recorded in the audit log. The Chat tab was not exercised |
| Claude Desktop on Linux | stdio | **Documented** | — | `setup claude-desktop` resolves the Linux config path (unit test in CI); the app itself has not been run on Linux |
| Kiro IDE | stdio | **Documented** | — | Same `mcp.json` format as Kiro CLI (tested); IDE itself not exercised |
| Cursor | stdio | **Documented** | — | Docs read 2026-12-27; `setup cursor` tested against a temporary home, the app not exercised |
| VS Code (GitHub Copilot) | stdio | **Documented** | — | Docs read 2026-12-27; the printed `code --add-mcp` command was not run |
| Windsurf (Devin Desktop) | stdio | **Documented** | — | Docs read 2026-12-27; `setup windsurf` tested against a temporary home, the app not exercised |
| Gemini CLI | stdio | **Documented** | — | Docs read 2026-12-27; `setup gemini-cli` tested against a temporary home, the program not exercised |
| Codex in the ChatGPT desktop app | stdio | **Tested** | app 26.1218.51550, its bundled codex-cli 0.180.0-alpha.5.1 | 2026-12-27, macOS, server 0.5.0. get_permissions through the bundled program (`codex exec`), recorded in the audit log as client `codex`; not repeated in the app's window |
| ChatGPT chats (desktop app, browser) | — | **Not supported** | app 26.1218.51550 | The server was not offered in an ordinary chat; see below |
| Linux, macOS, Windows hosts | — | **Tested** | GitHub-hosted `ubuntu-latest`, `macos-latest`, `windows-latest` | Full test suite in CI (`.github/workflows/ci.yml`); on Windows the config-ownership test is skipped (not implemented) |

## Claude Desktop

- Config: macOS `~/Library/Application Support/Claude/claude_desktop_config.json`,
  Windows `%APPDATA%\Claude\claude_desktop_config.json`, Linux
  `~/.config/Claude/claude_desktop_config.json` (`$XDG_CONFIG_HOME/Claude/` if set)
  (Settings → Developer → Edit Config).
- Linux: Claude Desktop is a beta for Debian-based distributions (Ubuntu 22.04+,
  Debian 12+, x86_64 and arm64) from Anthropic's apt repository
  (https://code.claude.com/docs/en/desktop-linux). Fedora and RHEL are not
  supported by Claude Desktop; use Claude Code there. The Linux config and log
  paths come from the MCP documentation; the Claude Desktop Linux page does not
  state them.
- Setup: `ai-filesystem-access setup claude-desktop` prints the entry;
  `ai-filesystem-access setup claude-desktop --apply` merges it (backup, preview,
  interactive confirmation, other servers preserved, refuses a name clash
  unless `--replace`). Fully quit and restart Claude Desktop.
- Entry:
  ```json
  {"mcpServers": {"files": {"command": "/usr/local/bin/ai-filesystem-access", "args": ["serve", "--client", "claude-desktop"]}}}
  ```
- Troubleshooting: logs in `~/Library/Logs/Claude/mcp*.log` (macOS),
  `%APPDATA%\Claude\logs` (Windows) or `~/.config/Claude/logs/mcp*.log` (Linux). Use an absolute `command` path. If every
  call returns `CLIENT_UNKNOWN`, run `ai-filesystem-access clients add claude-desktop`.
- Remote "custom connectors" require a public HTTPS server and are not used.
- Docs: https://modelcontextprotocol.io/docs/develop/connect-local-servers

## Claude Code

- Setup (user scope): `claude mcp add --scope user files -- /usr/local/bin/ai-filesystem-access serve --client claude-code`
  (`ai-filesystem-access setup claude-code` prints this). Project scope writes `.mcp.json`
  and requires per-user approval in Claude Code.
- Claude Code also has built-in Read/Write/Bash tools that ai-filesystem-access does not
  govern. If ai-filesystem-access should be the *only* file access path, restrict those in
  Claude Code's permission settings (e.g. deny `Bash`, `Read`, `Edit`, `Write`
  or scope them), and deny access to the ai-filesystem-access config directory.
- Allowing the tools without prompts: `--allowedTools mcp__files` (or
  per-tool `mcp__files__read_file`).
- Docs: https://code.claude.com/docs/en/mcp

## Kiro IDE

- Config: user `~/.kiro/settings/mcp.json` or workspace
  `<workspace>/.kiro/settings/mcp.json`. Precedence: custom agent
  `mcpServers` > workspace file > user file.
- Setup: `ai-filesystem-access setup kiro` (prints) / `--apply` (user file, with backup).
- Entry: same shape as Claude Desktop, optionally with `"disabled": false` and
  `"autoApprove": []`. Keep `autoApprove` empty for write/delete tools unless
  the ai-filesystem-access policy alone is an acceptable control.
- Docs: https://kiro.dev/docs/mcp/configuration/

## Kiro CLI

- Setup: `kiro-cli mcp add --name files --scope global --command /usr/local/bin/ai-filesystem-access --args serve --args --client --args kiro-cli`
  (`ai-filesystem-access setup kiro-cli` prints this) or a workspace `.kiro/settings/mcp.json`.
- The global file is shared with Kiro IDE, so both would use the same
  `--client` id. To give the CLI its own policy, register the server in a
  workspace file or a specific agent (`--agent <name>`) with `--client kiro-cli`.
- Non-interactive use: `--trust-tools=@files` trusts only this server's tools.
- Docs: https://kiro.dev/docs/cli/mcp/

## OpenAI Codex (ChatGPT desktop app, CLI and IDE extension)

- Setup: `codex mcp add ai-filesystem -- /usr/local/bin/ai-filesystem-access serve --client codex`
  (writes `[mcp_servers.ai-filesystem]` to `~/.codex/config.toml`, shared by the
  ChatGPT desktop app, the CLI and the IDE extension). Equivalent TOML:
  ```toml
  [mcp_servers.ai-filesystem]
  command = "/usr/local/bin/ai-filesystem-access"
  args = ["serve", "--client", "codex"]
  ```
- Avoid the server name `files`: ChatGPT has a built-in tool with that name and may use
  it instead.
- Codex can also run shell commands in its own sandbox; ai-filesystem-access does not
  govern those (see SECURITY.md).
- Docs: https://developers.openai.com/codex/mcp

## Cursor, VS Code, Windsurf and Gemini CLI

| | Setup | File |
|---|---|---|
| Cursor | `ai-filesystem-access setup cursor --apply` | `~/.cursor/mcp.json`, key `mcpServers`, with `"type": "stdio"` |
| VS Code | `ai-filesystem-access setup vscode` prints a `code --add-mcp` command | the user profile's `mcp.json`, key `servers`, with `"type": "stdio"` |
| Windsurf | `ai-filesystem-access setup windsurf --apply` | `~/.config/devin/mcp_config.json` (`$XDG_CONFIG_HOME/devin/` if set), Windows `%APPDATA%\devin\mcp_config.json`, key `mcpServers` |
| Gemini CLI | `ai-filesystem-access setup gemini-cli --apply` | `~/.gemini/settings.json`, key `mcpServers` |

- Windsurf is now called Devin Desktop and moved this file. When only the older
  `~/.codeium/windsurf` directory exists, `setup` uses `mcp_config.json` there.
- `--apply` needs plain JSON. A file with comments is left unchanged; add the printed
  entry by hand.
- All four have their own terminal and file tools, which ai-filesystem-access does not
  govern (see SECURITY.md).
- Docs: https://cursor.com/docs/mcp,
  https://code.visualstudio.com/docs/agents/reference/mcp-configuration,
  https://docs.devin.ai/windsurf/plugins/cascade/mcp,
  https://geminicli.com/docs/tools/mcp-server

## ChatGPT chats (desktop app and browser) — not supported

Codex is part of the ChatGPT desktop app and works there; see the Codex section above.
This section is about ordinary ChatGPT chats.

- **Desktop app:** OpenAI's documentation says that the ChatGPT desktop app, the Codex
  CLI and the IDE extension share one MCP configuration. An ordinary chat still did not
  offer the server on 2026-12-27 (app 26.1218.51550, macOS): three attempts, and no
  request reached it. Use a Codex chat.
- **Browser:** ChatGPT calls remote MCP servers over public HTTPS or through OpenAI's
  Secure MCP Tunnel. ai-filesystem-access refuses non-loopback listeners and does not
  implement OAuth. The tunnel's client can start a local stdio server without a public
  endpoint, but it has not been tested with ai-filesystem-access. It would let a cloud
  service reach your files, within the rules of the client you give it. If you use it,
  you take responsibility for who can use the tunnel.
- Docs: https://learn.chatgpt.com/docs/extend/mcp,
  https://developers.openai.com/api/docs/guides/secure-mcp-tunnels

## Other MCP clients

Any client that launches stdio servers works with
`ai-filesystem-access serve --client <id>`. Clients that only speak Streamable HTTP can
use the loopback transport:

```bash
ai-filesystem-access clients add my-tool
ai-filesystem-access clients token-create my-tool      # prints the token once
ai-filesystem-access serve --transport http --listen 127.0.0.1:8765
# client: POST http://127.0.0.1:8765/  with  Authorization: Bearer <token>
```

HTTP mode is stateless (no server→client requests), loopback-only, and checks
`Host`/`Origin` headers.
