# Changelog

## 0.6.2 — 2026-12-31

Security fixes; please update. There is no 0.6.1. None of the problems let a client read or change files outside its
rules. They were found in a review of the project, not reported as used by anyone.

- **Approvals are bound to what you approved.** After you approved a copy over an
  existing file, a delete or a move, a client could put other files of the same size
  or number in place first. Copies now include the hash of the content, and deletes
  and moves a fingerprint of every entry.
- **Moves need the approval of both rules.** A `move` or `bulk` approval required only
  by the destination's rule was not asked for.
- **More secret files are protected by default:** key files such as `id_rsa_github` and
  `id_ed25519_work`, `.envrc`, `*.env.local`, `credentials.csv` and similar,
  `client_secret*.json`, `*_accessKeys.csv`, `.htpasswd`, `.s3cfg`, `.boto`, `.dockercfg`,
  `kubeconfig` and `.codex/auth.json`. If a client needs one of them, add it to
  `allow_sensitive` of the rule or to `sensitive.exceptions`.
- **Moving or renaming a directory** checks the new path of every entry, so sensitive
  files cannot lose their protection and nothing lands under a `deny` rule.
- **Answers no longer reveal whether a path without access exists.** `check_access`
  leaves out `exists` and `resolved_path` for such paths.
- **Searches keep to the time limit.** A pattern with many `**` could take far longer.
  A search accepts at most 100 patterns.

## 0.6.0 — 2026-12-28

- **Change limit for temporary access:** `permissions grant ... --for 30m --max-changes 20`
  lets a client change at most 20 files or folders. Each created, changed, moved or
  deleted entry counts; a request that needs more than is left is refused as a whole
  (`CHANGE_LIMIT_REACHED`), and reading still works. Older releases ignore such a grant.
- `setup codex` suggests the server name `ai-filesystem` instead of `files`, because
  ChatGPT has its own tool named `files`. Other platforms keep `files`, and existing
  entries keep working.
- Documentation: Codex in the ChatGPT desktop app works with the Codex setup; ordinary
  ChatGPT chats do not offer the server.

## 0.5.0 — 2026-12-27

- **Claude plugin** for Claude Code, and for Cowork on your own computer: starts the
  installed `ai-filesystem-access` as the client `claude-plugin`, with a skill that
  explains refusals, approvals and setup. Install it from this repository with
  `claude plugin marketplace add mborchuk/ai-filesystem-access`.
- **Privacy page:** PRIVACY.md says what is read and stored, and how to delete it.
- **Ready-made rules:** `permissions preset documents|coding|add-only` sets up a folder
  in one step; `permissions presets` describes them.
- **Access that ends by itself:** `permissions grant ... --for 30m` (at most 24h) gives
  a client a folder or file for a limited time, also when ask mode is off.
- `audit summary` shows, per client, how many requests were allowed, refused or asked
  you, which paths were used most and what was refused.
- `permissions suggest` lists folders without a rule that a client kept asking for,
  with the command that would allow each one. It changes nothing.
- `audit.required: true` (off by default) refuses requests that cannot be written to
  the audit log, before anything is read or changed (`AUDIT_UNAVAILABLE`). Older
  releases reject a configuration with this key: update every copy and restart the AI
  clients before you set it.
- `setup` knows Cursor, VS Code, Windsurf (Devin Desktop) and Gemini CLI.
- The audit log is written again once a failed rotation can be repaired; before, the
  server stopped recording until it was restarted.

## 0.4.1 — 2026-12-25

- **Homebrew:** `brew install mborchuk/tap/ai-filesystem-access` on macOS and Linux.
- `setup` stores the link on your `PATH`, such as `/opt/homebrew/bin/ai-filesystem-access`,
  instead of the versioned directory it points to, so upgrading with a package
  manager does not break the AI client's configuration.

## 0.4.0 — 2026-12-25

- **One-click install** for Claude Desktop: releases include one `.mcpb` bundle for
  macOS, Windows and Linux. You choose read-only and read-and-write folders in
  the app; no configuration file is needed.
- `serve --read-folders <dir>... --write-folders <dir>...` starts without a
  `config.yaml` and allows only those folders. A `config.yaml` always wins over
  them, and deleting it while the server runs still denies everything.
- Releases include `server.json`, the entry for the official MCP Registry. The
  `publish-registry` workflow, started by hand, submits it.

## 0.3.0 — 2026-12-24

- Security: an approval can no longer be used more than once. Several identical
  requests sent at the same moment with the same `approval_id` could each run
  on one approval (all platforms, all earlier releases). The operation, paths
  and parameters were still exactly the ones you approved.
- **Ask mode** (`clients ask <id> on`, `ask_for_access: true`; off by default): a
  path that no rule covers asks for your approval instead of being denied.
  Access is limited to one path, read-only unless the client asks to write, and
  temporary (`approvals.grant_ttl`, default 1 hour), single-use or permanent as
  you choose. `deny` rules, configured rules, sensitive files and
  ai-filesystem-access's own files are never offered. See PERMISSIONS.md.
- `approvals watch` shows requests as they arrive and asks what to do;
  `approvals approve` accepts `--once`, `--for` and `--always`; `approvals
  grants` and `approvals revoke` manage temporary access. Your decisions are
  written to the audit log.
- Rules can cover a single file (`exact: true`); rules on a file now work, and
  `request_permission` on a file covers only that file.
- `request_permission` refuses a volume root, the home directory and its
  parents, and approving a request no longer replaces a `deny` rule.
- Approval prompts replace control and bidirectional characters in paths.
- An older release rejects a configuration that uses the new keys
  (`ask_for_access`, `exact`, `grant_ttl`): restart the AI clients after
  updating, before you turn ask mode on.
- Releases ship prebuilt binaries for macOS, Linux and Windows (amd64 and
  arm64), with `SHA256SUMS` and GitHub build-provenance attestations, built by
  the new `release-binaries` workflow. INSTALLATION.md and the README explain
  how to download, verify and install them.

## 0.2.2 — 2026-12-20

- Security: require Go 1.27.5. Go 1.27.4's standard library has four
  vulnerabilities fixed in 1.27.5 (GO-2026-7038 in `encoding/json`, which the
  server reaches when it decodes MCP messages; GO-2026-7049 and GO-2026-7051 in
  `net/http`; GO-2026-7052 in its HTTP/2 code). Rebuild with Go 1.27.5 or newer.
- Dependencies: MCP Go SDK v1.9.1 (was v1.8.0), `golang.org/x/text` v0.45.0
  (was v0.44.0).

## 0.2.1 — 2026-12-04

- CI pins its GitHub Actions to full commit SHAs (kept current by
  Dependabot) and does not keep the checkout token on disk.
- Every tool now declares all four MCP hints (`readOnlyHint`, `destructiveHint`,
  `idempotentHint`, `openWorldHint`) as explicit booleans; read-only tools
  previously omitted `destructiveHint`. `copy_file` is now marked destructive
  because `overwrite: true` replaces a file. A test enforces complete hints.
- `setup claude-desktop` supports Claude Desktop on Linux
  (`~/.config/Claude/claude_desktop_config.json`, honouring `XDG_CONFIG_HOME`);
  docs list the Linux config and log paths.

## 0.2.0 — 2026-11-29

Renamed from **files-mcp** to **ai-filesystem-access**. This is a breaking change
for existing installations; nothing about the permission model changed.

- Repository: `github.com/mborchuk/ai-filesystem-access`; Go module path to match.
  Install with
  `go install github.com/mborchuk/ai-filesystem-access/cmd/ai-filesystem-access@latest`.
- Binary and CLI: `ai-filesystem-access` (was `files-mcp`). Update the `command`
  of each AI client's server entry; the server entry name (`files`) and tool
  names are unchanged.
- MCP server name reported to clients: `ai-filesystem-access`.
- Configuration directory: `os.UserConfigDir()/ai-filesystem-access/`. If only the
  old `files-mcp/` directory exists it is still used, with a warning;
  `ai-filesystem-access config migrate` moves it.
- Environment variables: `AI_FILESYSTEM_ACCESS_CONFIG` and
  `AI_FILESYSTEM_ACCESS_STATE_DIR`; the old `FILES_MCP_*` names are still read.
- New HTTP tokens start with `afa_`; existing tokens keep working.
- Client config backups are named `*.ai-filesystem-access-backup-*`;
  `setup --rollback` also finds `*.files-mcp-backup-*` backups.
- `v0.1.0` declares the old module path and cannot be installed with `go install`
  from the renamed repository.

## 0.1.0 — 2026-11-29

First release, published as files-mcp.

- Filesystem engine with 19 MCP tools (read, write, self-service admin).
- Default-deny authorization: per-client, per-directory rules; profiles
  read_only, read_write_no_delete, read_write, custom, full_access, deny;
  deny-wins precedence; identity-based rule matching.
- Physical path resolution with symlink hop tracking; Windows path syntax
  validation; `os.Root`-scoped operations with identity verification (TOCTOU).
- Sensitive-file protection with explicit `allow_sensitive` grants and
  anti-laundering checks; hard boundaries for ai-filesystem-access's own state.
- Atomic writes, optimistic concurrency (`expected_sha256`), no-clobber
  create/move/rename, guarded recursive delete.
- Out-of-band approval workflow and permission requests via the CLI.
- Structured JSONL audit log with rotation and retention.
- stdio transport; loopback-only Streamable HTTP with bearer tokens.
- CLI: init, config, clients, permissions, approvals, audit, setup, doctor.
- CI on Linux, macOS and Windows; `hard_links: deny` enforced on Windows
  through the open file handle.
- Dependencies: MCP Go SDK v1.8.0, go.yaml.in/yaml/v3 v3.0.6, golang.org/x/text
  v0.44.0, golang.org/x/sys v0.44.0.
- Tested with Kiro CLI 3.7.1, the Codex app and the Claude desktop app (Code
  tab); configuration verified with Claude Code 2.1.331 and Codex CLI 0.136.0.
