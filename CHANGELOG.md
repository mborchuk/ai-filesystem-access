# Changelog

## 0.1.0 — 2026-11-29

First release.

- Filesystem engine with 19 MCP tools (read, write, self-service admin).
- Default-deny authorization: per-client, per-directory rules; profiles
  read_only, read_write_no_delete, read_write, custom, full_access, deny;
  deny-wins precedence; identity-based rule matching.
- Physical path resolution with symlink hop tracking; Windows path syntax
  validation; `os.Root`-scoped operations with identity verification (TOCTOU).
- Sensitive-file protection with explicit `allow_sensitive` grants and
  anti-laundering checks; hard boundaries for files-mcp's own state.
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
