# Security

ai-filesystem-access treats filesystem access as a privileged capability. This document
is the threat model, the list of controls, and — just as important — the
limits of what the service can guarantee.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through
[GitHub private vulnerability reporting](https://github.com/mborchuk/ai-filesystem-access/security/advisories/new)
(Security tab → "Report a vulnerability"). Include the ai-filesystem-access version, OS,
configuration (redacted) and steps to reproduce. You can expect an
acknowledgement within a week; fixes are released as soon as practical and
credited in the advisory unless you prefer otherwise.

Supported versions: only the
[latest release](https://github.com/mborchuk/ai-filesystem-access/releases/latest)
receives security fixes.

## Assets

- Contents and metadata of the user's files.
- Credentials and secrets on disk (SSH/GPG keys, cloud credentials, `.env`,
  browser profiles, password stores).
- ai-filesystem-access's own configuration (the policy), audit log and approval store.

## Trust boundaries and threat model

| Actor | Trusted? | Assumed capabilities |
|---|---|---|
| Local OS user / administrator | Yes | Owns the configuration; approves requests in a terminal |
| AI host application (Claude Desktop, Kiro, …) | Partially | Launches the server with a fixed `--client` id; relays tool calls |
| AI model / agent using the tools | **No** | Can send arbitrary tool calls and arguments, including malicious paths, crafted content, fake approval ids, prompt-injected instructions |
| Other local processes of the same user | Out of scope | Could edit the config or files directly (same OS privileges) |
| Other OS users | No | Must not be able to alter the policy |
| Network attackers | No | Must not reach the service |

The service is designed to be safe against a **malicious or compromised AI
client** that can only interact through MCP.

## Controls

### Default deny and central authorization
- No rule ⇒ deny. `defaults.access` must be `deny` (validation enforces it).
- Every operation is authorized in `internal/policy`; the MCP layer has no
  file access of its own. Each tool call is authorized independently, and
  multi-path operations (copy/move/rename) authorize source and destination.
- Unknown or disabled clients are denied. Client identity comes from the
  launch flag (stdio) or a bearer token (HTTP) — never from tool arguments.

### Path handling (traversal, aliasing)
- Inputs are rejected if empty, longer than `limits.max_path_length`, not
  valid UTF-8, or containing NUL, control or bidirectional-override
  characters.
- On Windows, UNC and device paths (`\\server\share`, `\\?\`, `\\.\`),
  drive-relative paths, alternate data streams (`:`), trailing dots/spaces,
  reserved device names (`CON`, `NUL`, `COM1`…) and 8.3 short-name aliases
  (`PROGRA~1`) are rejected before any filesystem access.
- Percent-encoding is never decoded: `%2e%2e` is a literal file name.
- Paths are resolved physically component by component; `..` is applied to
  the real parent. Authorization is never based on string prefixes
  (`/home/u/work-evil` is not inside `/home/u/work`; tested).
- Rules are matched by **file identity** (device+inode / volume+file index)
  whenever the rule directory exists, which defeats case-insensitive aliases
  (`Secret` vs `SECRET`), Unicode normalization aliases (NFC vs NFD on APFS)
  and symlinked aliases. For rule paths that do not exist yet, names are
  compared after NFC normalization; deny rules additionally fold case on
  macOS/Windows (over-matching a deny is safe; allow rules are never folded).

### Symlinks, hard links and reparse points
- `security.symlinks: deny` (default): any path that *traverses* a symlink
  located inside one of the client's configured directories is refused.
  Symlinks *above* the configured directories (e.g. macOS `/tmp → /private/tmp`)
  are followed because they are administrator-controlled.
- `follow_within_scope`: links are followed, and the **final real path** must
  itself be authorized; links located under a deny rule are never followed.
- Tree walks (search, recursive delete, directory move checks) never follow
  symlinks. Deleting/moving/renaming a symlink acts on the link itself.
- `security.hard_links: deny` (default): reading or editing a regular file
  with more than one hard link is refused, because another link may live in a
  denied location. Writes always replace files via atomic rename, so writing
  to a hard link never modifies the shared inode (tested).
- Windows junctions and other reparse points are never traversed (fail closed).

### TOCTOU (time-of-check/time-of-use)
- After authorization, all operations run inside an `os.Root` opened at the
  governing rule directory and verified by identity. `os.Root` performs
  descriptor-relative, symlink-checked traversal, so a component swapped for a
  symlink after the check cannot lead outside that directory.
- Inside the root, the opened object's identity (`fstat`) must match the
  authorized identity; parents of created/replaced files are verified the
  same way; recursive deletes re-verify each entry before unlinking it.
  Mismatches fail with `CONCURRENT_MODIFICATION`.
- Tests simulate the race deterministically with a hook that swaps files and
  directories for symlinks between check and use (`internal/fsops/toctou_test.go`).

### Sensitive files
- A built-in pattern list (see `internal/policy/sensitive.go`) covers `.ssh`,
  `.aws`, `.gnupg`, `.kube`, `.docker`, `.azure`, gcloud/gh config, `.env`,
  `.env.*`, `*.env`, `.envrc`, private keys (`id_rsa*`, `id_ed25519*`, `*.pem`,
  `*.key`, `*.p12`, …), credential files (`.netrc`, `.npmrc`, `.pypirc`,
  `.git-credentials`, `credentials` and `credentials.json`/`.csv`/`.yaml`/…,
  `client_secret*.json`, `*.tfstate`, …), password stores, browser profile databases
  and OS credential stores. Patterns match path components
  case-insensitively, anywhere in the real path.
- Leaf exceptions: `.env.example`, `.env.sample`, `.env.template`,
  `.env.dist`, `.env.defaults`, `*.pub` (a `.pub` inside `.ssh` stays
  protected by `.ssh`).
- **Policy for explicit grants:** a broad allow (even `full_access`) never
  implies sensitive access. A rule must list the pattern in `allow_sensitive`.
  Wildcard grants (`*`) are ignored.
- Sensitive content cannot be laundered: copying, moving or renaming a
  sensitive file is only allowed to a destination covered by the same pattern
  and explicitly granted there. When a directory is moved or renamed, this is
  checked for every entry inside it.
- Content search skips sensitive files; listings mark them `restricted`.

### Hard boundaries
- The configuration directory and the state directory (audit log, approvals)
  are denied for every client, operation and profile, including
  `full_access`. Moving or recursively deleting any ancestor of them is
  refused.

### Destructive operations
- `create_file` never overwrites; `move_file`/`rename_file` never overwrite
  (no-clobber via `link(2)` + `unlink(2)` for files).
- `write_file`/`edit_file` support optimistic concurrency (`expected_sha256`)
  and re-check the target immediately before the atomic rename.
- Recursive delete and directory moves first enumerate the whole tree and
  require permission on every entry; directories containing other rule
  locations, sensitive files or protected locations are refused as a whole.
  The configured rule directories themselves cannot be deleted or moved.
- Approval triggers (`delete`, `recursive_delete`, `overwrite`, `move`,
  `bulk`) can be required globally, per client and per rule. A move needs the
  approvals of both the source's and the destination's rule. `overwrite` covers
  `write_file` and `copy_file`; `edit_file` never asks, although an edit can
  replace all the text of a file. A client that may delete can also delete a file
  and create it again: add `delete` if every replacement must be approved.

### Approvals
- The AI can only create a pending request. The human approves it with
  `ai-filesystem-access approvals approve <id>`, which **requires an interactive
  terminal** and an explicit `yes`; there is no bypass flag.
- An approval is bound (SHA-256) to the client, operation, resolved paths and
  parameters, expires after `approvals.ttl`,
  and is consumed atomically exactly once. AI-supplied strings such as
  "yes"/"approved" or fabricated ids are rejected (tested).
- The parameters pin what you approve: the hash of the new content for
  `write_file` and `copy_file`, and for deletes and moves a fingerprint of every
  entry (path, type, size, modification time). If any of it changes after you
  approve, the approval no longer works and the client has to ask again.
- The approval store is inside a hard boundary.
- **Ask mode** (`ask_for_access`, off by default) turns "no rule covers this
  path" into a request. Approved access is a grant for one client, one real path
  and one profile; it expires, can be single-use and can be revoked. Grants never
  override `deny` rules, configured rules, sensitive patterns or hard
  boundaries, are ignored when the path later leads through a symlink, and are
  created only by the CLI on an interactive terminal. Approvals, denials and
  revocations are written to the audit log. See
  [ADR-0006](docs/adr/0006-ask-mode.md).
- Prompts replace non-printable and bidirectional characters in paths, so a
  file name cannot disguise what you approve.

### No code execution
- There is no tool that executes programs, shells, scripts or subprocesses,
  and `chmod` is not exposed. `execute` is not an operation in the model.

### Existence of files
- Answers about a path the client has no access to do not say whether something
  exists there: the denial is the same as for a missing path, and `check_access`
  leaves out `exists` and `resolved_path`. Ask mode is an exception, see the known
  limitations.

### Resource limits
- Read/write/hash/search-file size limits, multi-read count, list/search
  result limits, depth and visited-entry limits, a per-request timeout (also
  checked for each entry of a search), glob matching in polynomial time, and
  RE2 regular expressions (linear time, no catastrophic backtracking).
- FIFOs, sockets and devices are refused before opening; reads open with
  `O_NONBLOCK` so a FIFO swapped in after validation cannot hang the server.

### Configuration integrity
- Strict YAML parsing: unknown keys are errors (a typo can't silently weaken
  a policy). `full_access` requires `confirm_full_access: true`; duplicate
  rules for the same directory are errors.
- On Unix the server refuses configuration files or directories that are
  writable by group/others or not owned by the current user.
- CLI changes are validated, backed up and written atomically. Privilege-
  increasing CLI commands require interactive confirmation.
- Without a configuration file, `serve` can take its folders from the command line
  (`--read-folders`, `--write-folders`); the one-click bundle works this way. The
  app that starts the server is trusted to pass what the user chose, as it is for
  `--client`. A configuration file always wins, and one that disappears while the
  server runs denies everything instead of bringing the folders back.

### Transport security
- stdio is the default and is not network-reachable.
- HTTP listens only on loopback addresses (non-loopback is refused), requires
  a per-client bearer token (stored only as SHA-256), validates `Host` and
  `Origin` headers against DNS rebinding, is stateless (every request is
  authenticated; no session can be shared across clients) and limits body
  size and timeouts.

### Audit
- One JSON event per request with client, session, request id, tool,
  operation, requested/resolved/destination path, decision, code, reason,
  result, error category, duration, byte/entry counts and approval id. No
  contents, tokens or secrets; free-text fields are sanitized and truncated.
- Files are created `0600` inside a hard boundary; rotation and retention are
  configurable.
- If the log cannot be written, requests still run and the failure goes to stderr.
  `audit.required: true` refuses them instead, before anything is read or changed.

## Known limitations (read these)

1. **Agents with their own shell or file tools are not constrained by
   ai-filesystem-access.** Claude Code, Codex, Kiro and similar agents can run shell
   commands or use built-in file tools as the same OS user. Such an agent
   could read files directly or edit the ai-filesystem-access configuration. ai-filesystem-access
   only governs access *through MCP*. Use the host's own permission system
   (sandboxing, deny rules for its built-in file/shell tools, and denying
   access to the ai-filesystem-access config directory) in addition to ai-filesystem-access. The
   interactive-terminal requirement for approvals and grants raises the bar
   but cannot stop a same-user agent that controls a pseudo-terminal.
2. **Data that the AI has legitimately read can be written elsewhere.**
   ai-filesystem-access prevents copying/moving sensitive files to unprotected names, but
   cannot track data flowing through the model (e.g. read a granted `.env`
   and `write_file` its contents into `notes.txt`). Treat `allow_sensitive`
   as "the model will know these secrets".
3. **Same-user local processes** can modify files between operations; the
   identity checks detect replacement but cannot prevent a process from
   changing data you later read.
4. **Windows:** configuration ownership/ACL checks are not implemented (only
   Unix permission bits are checked), so an insecurely shared configuration
   is not refused there. `hard_links: deny` is enforced by reading the link
   count from the open file handle; `get_file_info` still reports
   `hard_links` as 1 on Windows. Junctions are refused rather than resolved.
   The full test suite runs in CI on Windows, except the ownership test.
5. **Linux:** `os.Root` does not prevent crossing mount points or bind mounts
   inside an authorized directory, and does not block `/proc`-style special
   files if you authorize such trees. Do not authorize `/proc`, `/sys` or
   `/dev`.
6. **Residual race windows:** (a) for `write_file` with `expected_sha256`,
   between the final identity/mtime re-check and the rename (microseconds);
   (b) directory moves and moves on filesystems without hard-link support use
   check-then-rename, so a destination created concurrently could be
   replaced; (c) a crash can leave a `.ai-filesystem-access-*.tmp` file in an authorized
   directory.
7. **stdio payload size:** the JSON-RPC message is decoded by the SDK before
   size limits are applied, so very large stdio messages consume memory
   before being rejected (HTTP enforces a body limit).
8. **Symlink metadata:** `get_file_info` on a symlink reports its target
   string even if the target is outside the authorized tree (the target is
   not accessed).
9. **Name-based sensitive matching** can over-block (e.g. Keynote `*.key`
   files) — add `sensitive.exceptions` — and can't recognize secrets in files
   with innocuous names.
10. **No remote/multi-user deployment.** ChatGPT in the browser needs a public
    HTTPS endpoint or a tunnel; ai-filesystem-access deliberately offers neither.

11. **`audit.required` proves a write, not storage.** It checks that the operating
    system accepted each record. It does not notice when another program running as
    you deletes or edits the log.

12. **`--max-changes` counts files, not damage.** One allowed change can still replace a
    whole file. The count applies to that temporary access only: a permanent rule for the
    path has no such limit.

13. **Ask mode shows whether a path exists.** With `ask_for_access`, a client gets
    `NOT_FOUND` for a missing path and an approval request for an existing one, so
    that you are not asked about files that do not exist. Paths under `deny` rules,
    sensitive files and protected locations are not revealed this way.

## Security testing

`make test` runs `tests/security` (traversal, prefix confusion, encoded and
Unicode/case aliases, absolute/relative/nested symlink escapes, symlink
policy, hard links, special files, sensitive files and laundering, hard
boundaries, unauthorized copy/move, recursive and bulk delete safeguards,
approval forgery/reuse/mismatch, ask-mode grants (scope, expiry, swapped paths, single use), concurrent modification, limits, audit
content) and `internal/fsops/toctou_test.go` (deterministic race
simulation). `tests/security/fuzz_test.go` turns random input into paths and calls
of every file operation and checks that nothing outside the rules is read or changed:
`go test ./tests/security -run '^$' -fuzz FuzzEscape -fuzztime 1m`. All tests use temporary directories with synthetic files.
