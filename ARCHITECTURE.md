# Architecture

ai-filesystem-access is one filesystem engine with one authorization model, exposed to
many AI clients through the Model Context Protocol (MCP).

```
 AI clients     Claude Desktop · Claude Code · Kiro IDE · Kiro CLI · Codex · other MCP clients
                        │ stdio (launched per client)          │ Streamable HTTP (127.0.0.1 only)
                        ▼                                      ▼
 Transport      internal/mcpserver ── binds a client identity to every request
                  stdio: --client <id> launch flag             HTTP: bearer token → client id
                        │   (no authorization logic in this layer)
                        ▼
 Engine         internal/fsops ── one method per operation, all with the same prologue:
                  resolve → authorize → open scoped root → verify identity → operate → audit
                        │                        │                     │
                        ▼                        ▼                     ▼
 Security       internal/pathsec          internal/policy        internal/audit
                  physical path             default-deny rules,    JSONL, rotation,
                  resolution, input         profiles, sensitive    no contents
                  validation, identity      patterns, hard         internal/approval
                                            boundaries             out-of-band human approval
                        │
                        ▼
 OS adapter     os.Root (openat-style, descriptor-relative), lstat, fstat identity checks
                  platform files: *_unix.go / *_windows.go
                        │
                        ▼
                Local filesystem (macOS · Linux · Windows)

 Admin plane    internal/cli + internal/config + internal/platform
                  ai-filesystem-access init/config/clients/permissions/approvals/audit/setup/doctor
                  (never reachable through MCP)
```

## Components

| Package | Responsibility | Depends on |
|---|---|---|
| `cmd/ai-filesystem-access` | Entry point | `cli` |
| `internal/cli` | Server launch and trusted administration commands | everything |
| `internal/mcpserver` | MCP tool registration, stdio and loopback HTTP transports, token auth, runtime wiring | `fsops`, SDK |
| `internal/fsops` | The filesystem engine: every operation, limits, atomic writes, concurrency checks, approval enforcement | `pathsec`, `policy`, `audit`, `approval` |
| `internal/policy` | Authorization engine: snapshots, rule matching, profiles, sensitive patterns, hard boundaries | `config`, `pathsec` |
| `internal/pathsec` | Input validation and physical path resolution with identity tracking | stdlib, `x/text` |
| `internal/config` | Schema, strict parsing, validation, permission checks, atomic save with backup, hot reload | `yaml` |
| `internal/audit` | Structured audit log | stdlib |
| `internal/approval` | Approval/permission request store and temporary grants | `config` |
| `internal/platform` | Per-platform configuration knowledge (snippets, safe JSON merge) | stdlib |
| `internal/glob` | `**` glob matching for search | stdlib |

The engine (`fsops`, `policy`, `pathsec`) has no knowledge of MCP or of any
AI vendor. `mcpserver` contains no authorization decisions; it cannot bypass
the engine because the engine's methods are the only code that touches files.

## Request lifecycle

Every `fsops` method follows the same steps (see `internal/fsops/service.go`):

1. **Snapshot.** Load the current configuration (re-read if the file changed)
   and resolve the caller's rules against the live filesystem. An invalid or
   insecure configuration produces a snapshot that denies everything.
2. **Resolve.** `pathsec.Resolve` validates the input (length, UTF-8, control
   and bidi characters, Windows device/UNC/ADS/short-name syntax), expands
   `~`, applies the client's base directory to relative paths and walks the
   path one component at a time with `lstat`. `..` is applied to the
   *physical* parent; every symlink is detected, recorded as a "hop" and
   resolved. The result is the real path plus the file identity
   (device+inode / volume+file-index) of every existing component.
3. **Authorize.** `policy.Snapshot.Decide(op, resolved)` returns allow/deny
   with a code and a human-readable reason (see PERMISSIONS.md).
4. **Open the scope.** An `os.Root` is opened at the governing rule's
   directory and its identity is compared with the resolved identity. From
   here on, the kernel-level `os.Root` guarantees that no path operation can
   leave that directory, even if the tree is modified concurrently.
5. **Operate and verify.** The operation uses the real relative path inside
   the root. After opening, the object's `fstat` identity must equal the
   identity that was authorized; parents of created/replaced files are
   verified the same way. Any mismatch fails closed with
   `CONCURRENT_MODIFICATION`.
6. **Audit.** One structured event per request (allow, deny, error,
   approval_required), never containing file contents.

## Key design decisions

- **Go + official MCP Go SDK** — `os.Root` provides traversal-resistant,
  descriptor-relative file access on Unix and Windows; single static binary;
  small dependency set. See [ADR-0001](docs/adr/0001-language-and-sdk.md).
- **Physical resolution and identity matching** instead of string prefixes —
  rules are matched by file identity, which is immune to case, Unicode
  normalization and symlink aliasing. See [ADR-0002](docs/adr/0002-path-resolution.md).
- **Deny-wins, most-specific-allow precedence** with no implicit inheritance
  of privileges across deny rules. See [ADR-0003](docs/adr/0003-rule-precedence.md).
- **Out-of-band approvals** through the CLI on an interactive terminal; the
  AI can only create requests. See [ADR-0004](docs/adr/0004-approvals.md).
- **stdio first, loopback HTTP second, no remote mode.** See
  [ADR-0005](docs/adr/0005-transports.md).
- **Client identity from the launch binding**, never from tool arguments or
  self-reported `clientInfo`. One stdio process serves exactly one client id;
  HTTP is stateless and authenticates every request.
- **Hot reload, fail closed.** Revocations apply to the next request of every
  active session. A broken configuration denies everything rather than
  keeping a stale, broader policy.

## Data locations

| Data | Default location | Notes |
|---|---|---|
| Configuration | `os.UserConfigDir()/ai-filesystem-access/config.yaml` (macOS: `~/Library/Application Support/ai-filesystem-access/`, Linux: `~/.config/ai-filesystem-access/`, Windows: `%AppData%\ai-filesystem-access\`) | Override with `--config` or `AI_FILESYSTEM_ACCESS_CONFIG` |
| Config backups | `<config dir>/backups/` | Written before every CLI change |
| Audit log | `<config dir>/state/audit/audit.jsonl` (+ rotated files) | Override state dir with `AI_FILESYSTEM_ACCESS_STATE_DIR` |
| Approval requests | `<config dir>/state/approvals/` | One JSON file per request |
| Temporary grants | `<config dir>/state/grants/` | One JSON file per grant; see [ADR-0006](docs/adr/0006-ask-mode.md) |

The configuration directory and state directory are **hard boundaries**:
they are denied for every client and every operation, regardless of rules.
