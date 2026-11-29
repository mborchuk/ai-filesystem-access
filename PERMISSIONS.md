# Permission model

## Concepts

- **Client** — one AI integration identity (e.g. `claude-desktop`, `kiro`).
  Each client has its own rules; clients never see each other's settings.
- **Rule** — `{path, access, …}` granting or denying a directory tree.
- **Profile** — the `access` value: a named set of operations.
- **Operation** — one authorizable capability.

## Operations

| Operation | Used by | Meaning |
|---|---|---|
| `list` | list_directory | Read directory entries |
| `read` | read_file, read_multiple_files, get_file_hash, search_content (per file), copy_file (source) | Read file contents |
| `search` | search_files, search_content | Recursive search |
| `metadata` | get_file_info, list_directory details | Stat information |
| `create_file` | create_file, write_file (new file), move_file (destination, files) | Create a new file |
| `create_directory` | create_directory, create_parents, move_file (destination, dirs) | Create directories |
| `write` | write_file (existing file), copy_file overwrite | Replace a file's content |
| `edit` | edit_file | Targeted in-place replacement |
| `copy` | copy_file (destination) | Copy into a location |
| `move` | move_file (source and destination, every entry of a moved directory) | Move across directories |
| `rename` | rename_file (source and new name) | Rename within a directory |
| `delete` | delete_file (every entry when recursive) | Remove files/links/directories |
| `chmod` | — | Reserved; not implemented, never granted by a profile |

There is no `execute` operation: the service never runs code.

## Profiles

| Profile | list | read | search | metadata | create_file | create_directory | write | edit | copy | rename | move | delete |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `deny` | | | | | | | | | | | | |
| `read_only` | ✓ | ✓ | ✓ | ✓ | | | | | | | | |
| `read_write_no_delete` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | | |
| `read_write` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `full_access` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `custom` | as listed in `operations` |

Notes:
- `read_write_no_delete` excludes `move` because a move removes the source.
  Overwriting via `copy_file overwrite=true` needs `write` on the destination;
  `move_file`/`rename_file` never overwrite.
- `full_access` grants the same operations as `read_write` and exists to make
  broad grants (e.g. a whole home directory) explicit: it requires
  `confirm_full_access: true`, is flagged by `doctor`/`config validate`, and
  is never a default. It still respects OS permissions, hard boundaries,
  sensitive-file protection, symlink/hard-link policy and approvals.

## Rule evaluation

For a request `(client, operation, path)`:

1. The configuration must be valid and securely owned; the client must exist
   and be enabled. Otherwise: `CONFIG_INVALID`, `CLIENT_UNKNOWN`,
   `CLIENT_DISABLED`.
2. The path is resolved to its **real path** (see SECURITY.md). Rules are
   matched against the real path, by file identity where possible.
3. **Hard boundaries** (ai-filesystem-access's config and state directories) ⇒
   `HARD_BOUNDARY`.
4. **Deny wins:** if *any* `deny` rule matches the path (the path is at or
   below the rule's directory) ⇒ `DENIED_BY_RULE`. A deeper allow rule cannot
   re-open a denied tree.
5. Otherwise the **most specific** (deepest) matching allow rule governs.
   If two rules name the same directory through different spellings (e.g. a
   symlinked alias), only operations allowed by **both** are granted.
6. No matching rule ⇒ `NO_MATCHING_RULE` (default deny).
7. If the path traverses a symlink located inside any of the client's rule
   directories: with `security.symlinks: deny` ⇒ `SYMLINK_DENIED`; links under
   a deny rule are never followed.
8. The operation must be in the governing rule's profile ⇒ otherwise
   `OPERATION_NOT_PERMITTED`.
9. Sensitive patterns matching any component of the real path must be listed
   in the governing rule's `allow_sensitive` ⇒ otherwise `SENSITIVE_PATH`.
10. Approval triggers (global ∪ client ∪ rule) are attached to the decision;
    the operation then decides whether a trigger applies (see below).

Operations on two paths authorize both. Tree operations (recursive delete,
directory move) authorize every entry and refuse directories that contain
another rule's directory or a protected location (`POLICY_BOUNDARY`).

### Worked example

```yaml
clients:
  claude-desktop:
    enabled: true
    directories:
      - {path: "~/Work", access: read_write}
      - {path: "~/Work/clients", access: read_only}
      - {path: "~/Work/clients/acme/contracts", access: deny}
      - {path: "~/Work/app", access: read_write, allow_sensitive: [".env.local"]}
```

| Request | Result | Why |
|---|---|---|
| write `~/Work/notes.md` | allowed | `~/Work` read_write |
| write `~/Work/clients/a.txt` | `OPERATION_NOT_PERMITTED` | deeper read_only rule governs |
| read `~/Work/clients/acme/contracts/x.pdf` | `DENIED_BY_RULE` | deny wins |
| read `~/Work/clients/acme/contracts/../notes.txt` | allowed | resolves to `~/Work/clients/acme/notes.txt` |
| read `~/Work/app/.env.local` | allowed | explicitly granted |
| read `~/Work/app/.env` | `SENSITIVE_PATH` | `.env` not granted |
| read `~/Work/.ssh/id_ed25519` | `SENSITIVE_PATH` | sensitive, not granted |
| read `~/Documents/x` | `NO_MATCHING_RULE` | default deny |
| delete `~/Work/clients` (recursive) | `OPERATION_NOT_PERMITTED` | read_only on that tree |
| delete `~/Work` | `POLICY_BOUNDARY` | rule directories can't be deleted |

## Approvals

| Trigger | Applies to |
|---|---|
| `delete` | every `delete_file` |
| `recursive_delete` | `delete_file` with `recursive: true` on a directory |
| `overwrite` | `write_file` on an existing file; `copy_file` with `overwrite: true` |
| `move` | every `move_file` |
| `bulk` | delete/move affecting more than `limits.bulk_threshold` entries |

Default: `[recursive_delete, bulk]`. Clients (`require_approval`) and rules
(`require_approval`) can add triggers; nothing can remove a global trigger.

Flow: the tool returns `APPROVAL_REQUIRED` with an `approval_id`; the user
reviews and runs `ai-filesystem-access approvals approve <id>` in a terminal; the client
retries the identical call with `approval_id`. The approval is single-use,
expires after `approvals.ttl`, and only matches the same client, operation,
paths and parameters.

## Permission requests

`request_permission(path, access, reason)` records a request for
`read_only`, `read_write_no_delete` or `read_write` (never `custom` or
`full_access`). The user approves it with `ai-filesystem-access approvals approve <id>`,
which adds or updates the rule (with a config backup). Disable per client with
`allow_permission_requests: false`.

## Inspection

- `get_permissions` — the client's own rules, effective operations, approval
  triggers, symlink/hard-link policy, sensitive patterns and limits.
- `check_access(path, operation?)` — dry run with code, reason and governing rule.
- `get_file_info` — includes `allowed_operations` for that path.
- CLI: `ai-filesystem-access permissions list` and
  `ai-filesystem-access permissions check --client X --path P --operation O`.
