# Configuration reference

The configuration is a single YAML file (default
`os.UserConfigDir()/ai-filesystem-access/config.yaml`; override with `--config` or
`AI_FILESYSTEM_ACCESS_CONFIG`). It is parsed strictly — **unknown keys are errors** — and
validated on every load. An invalid file, or (on Unix) one that is writable by
group/others or owned by another user, makes the server deny every request
until it is fixed. Changes take effect on the next request; no restart needed.

Prefer the CLI (`ai-filesystem-access clients …`, `ai-filesystem-access permissions …`), which
validates, backs up the previous file to `<config dir>/backups/`, and writes
atomically. Hand edits are fine; comments are preserved only until the next
CLI change (the CLI rewrites the file).

## Full schema

```yaml
version: 1                       # required; only 1 is supported

defaults:
  access: deny                   # must be "deny"

security:
  symlinks: deny                 # deny | follow_within_scope
  hard_links: deny               # deny | allow

limits:                          # 0/omitted = default shown
  max_read_bytes: 10485760       # 10 MiB per read_file / combined read_multiple_files
  max_write_bytes: 10485760      # 10 MiB per write/create/edit
  max_hash_bytes: 1073741824     # 1 GiB for get_file_hash and copy_file
  max_multi_read_files: 50
  max_search_results: 500
  max_search_depth: 32
  max_search_entries: 100000     # entries visited per search/tree walk
  max_search_file_bytes: 2097152 # files larger than this are skipped by search_content
  max_list_entries: 5000
  max_path_length: 4096
  bulk_threshold: 100            # entries above which the "bulk" approval trigger applies
  max_pending_requests: 20       # per client
  operation_timeout: 30s

approvals:
  required_for: [recursive_delete, bulk]   # delete | recursive_delete | overwrite | move | bulk (see SECURITY.md)
  ttl: 30m                       # pending requests expire; approvals are usable for one ttl
  grant_ttl: 1h                  # how long approved temporary access lasts (at most 24h)

audit:
  enabled: true
  max_size_mb: 10                # rotate when the active file exceeds this
  max_files: 10                  # rotated files kept
  retention_days: 90
  stderr: false                  # also mirror events to stderr (host MCP logs)
  required: false                # true: refuse requests that cannot be recorded (see below)

sensitive:
  use_defaults: true             # built-in patterns (see SECURITY.md)
  patterns: []                   # extra patterns, e.g. ["*.secret", "company/vault"]
  exceptions: []                 # leaf-name patterns never considered sensitive

clients:
  <client-id>:                   # [a-z0-9][a-z0-9_-]{0,63}
    enabled: true
    description: "optional"
    base_directory: "~/Work"     # for relative paths; default: first allow rule
    ask_for_access: false        # true: paths without a rule ask for your approval instead of being denied
    require_approval: [delete]   # adds triggers for this client
    allow_permission_requests: true
    expose_audit_summary: true
    http_tokens:                 # managed by `ai-filesystem-access clients token-create`
      - {id: t1700000000, sha256: "<hex>", created: 2026-01-01T00:00:00Z}
    directories:
      - path: "~/Work"           # absolute or ~/...; no $ENV expansion
        access: read_write       # deny | read_only | read_write_no_delete | read_write | custom | full_access
        exact: false             # true: only this path (one file), nothing below it; not valid with deny
        operations: []           # only for custom
        allow_sensitive: []      # sensitive patterns explicitly granted under this rule
        require_approval: []     # adds triggers for paths governed by this rule
        confirm_full_access: false  # must be true for full_access
```

## Refusing requests that cannot be recorded

By default a request still runs when the audit log cannot be written, for example
because the disk is full; the failure is only reported on stderr. With
`audit.required: true`:

- Each request is first recorded as `started`, before it reads or changes a file. If
  that fails, it is refused with `AUDIT_UNAVAILABLE`.
- If only the result cannot be recorded, the client gets `AUDIT_UNAVAILABLE` instead
  of the result. A change may already have been made then, and the `started` record
  shows which one.

The log grows about twice as fast. Versions up to 0.4.1 do not know this setting and
refuse everything when it is in the file, so update every copy of the program first.

## Windows paths in YAML

Inside **double quotes**, YAML treats backslashes as escapes, so
`"C:\Users\me\Work"` fails to parse (`\U` is read as a Unicode escape). Use
forward slashes (`"C:/Users/me/Work"`), single quotes (`'C:\Users\me\Work'`)
or no quotes. The CLI writes valid YAML for you.

## Validation rules

- `version` must be `1`; `defaults.access` must be `deny`.
- Client ids: lowercase letters, digits, `-`, `_`; max 64 chars.
- Rule paths must be absolute or start with `~/`. Two rules of one client
  may not name the same directory (case-insensitive on macOS/Windows).
- `custom` requires a non-empty `operations` list of known operations;
  `operations` is invalid with other profiles.
- `full_access` requires `confirm_full_access: true`.
- `audit.required: true` needs `audit.enabled: true`.
- `deny` rules may not carry `allow_sensitive` or `require_approval`.
- Approval triggers and sensitive patterns are syntax-checked; sensitive
  patterns are relative (`.env.*`, `Library/Keychains`), never absolute.
- Size limits must be non-negative; read/write limits ≤ 1 GiB.

`ai-filesystem-access config validate` reports errors and warnings (full_access,
sensitive grants, disabled protections, missing paths).

## Examples

See [`config/examples/`](config/examples/):

| File | Scenario |
|---|---|
| `minimal.yaml` | One client, one read-only directory |
| `developer.yaml` | Several clients with different profiles, nested rules, approvals |
| `custom-operations.yaml` | Operation-level permissions and an inbox-style drop folder |
| `full-access.yaml` | Explicit full access to a home directory with deny carve-outs |
| `http.yaml` | A client authenticated over loopback HTTP |

## Environment variables

| Variable | Effect |
|---|---|
| `AI_FILESYSTEM_ACCESS_CONFIG` | Configuration file path (when `--config` is not given) |
| `AI_FILESYSTEM_ACCESS_STATE_DIR` | State directory (audit log, approvals, temporary grants); default `<config dir>/state` |

## Backup, recovery and migration

- Every CLI modification first copies the current file to
  `<config dir>/backups/config-<UTC timestamp>.yaml`.
- `ai-filesystem-access config backups` lists them; `ai-filesystem-access config restore <file>`
  validates a backup and restores it (interactive confirmation, and the
  current file is itself backed up).
- Schema migrations: the file carries `version`. Future versions will ship a
  `ai-filesystem-access config migrate` command that writes a backup first; this build
  refuses unknown versions rather than guessing.
- To reset: `ai-filesystem-access init --force` (keeps a backup).
