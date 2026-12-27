# Permission model

## Concepts

- **Client** — one AI integration identity (e.g. `claude-desktop`, `kiro`).
  Each client has its own rules; clients never see each other's settings.
- **Rule** — `{path, access, …}` granting or denying a directory tree.
- **Profile** — the `access` value: a named set of operations.
- **Operation** — one authorizable capability.
- **Grant** — temporary access you approved on request (see *Ask mode*) or gave with `--for`.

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

## Presets

Ready-made rules for one folder. You confirm them like any other grant, and can change
or revoke them afterwards.

| Preset | Rules |
|---|---|
| `documents` | `read_only` |
| `coding` | `read_write`, with your approval for deleting and moving; `deny` on the folder's `.git` |
| `add-only` | `custom`: read, search and add new files and folders; never change or delete |

```bash
ai-filesystem-access permissions preset coding --client codex --path ~/Work/app
```

`coding` blocks `.git` because a changed hook or setting there runs commands the next
time you use git. Only the `.git` directly in the folder is covered, so use it on one
project, not on a folder of projects.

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
   A rule on a single file, or with `exact: true`, covers only that path.
6. No matching rule ⇒ a temporary grant for the path decides, if there is one.
   Otherwise `NO_MATCHING_RULE` (default deny), or `APPROVAL_REQUIRED` when the
   client has `ask_for_access: true`.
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

## Ask mode

By default a path without a rule is denied. With ask mode the AI client can use
other files too, but you approve each one first:

```bash
ai-filesystem-access clients ask claude-desktop on
```

Leave this running in a terminal to answer requests as they arrive:

```bash
ai-filesystem-access approvals watch
```

| Answer | Effect |
|---|---|
| `once` | This one operation, one time (within `approvals.ttl`) |
| `temp` | For `approvals.grant_ttl` (default 1 hour) |
| `always` | Adds a permanent rule to the configuration |
| `deny` | Refuses; the same request is not shown again for `approvals.ttl` |
| `skip` | Leaves the request open |

`approvals approve <id>` does the same for one request: temporary by default, or
`--once`, `--for 2h` (at most 24h) or `--always`. After approval the client
repeats the same call.

What a request covers:

- **Exactly one path.** Listing or searching a folder asks for that folder and
  everything in it; the prompt says so.
- **The least access that works:** `read_only` for reading,
  `read_write_no_delete` for writing, `read_write` for moving or deleting. Being
  allowed to read a file does not allow changing it; that is asked separately.
- Operations with their own approval trigger (e.g. `delete`, if configured)
  still need that approval as well.

What is never asked, only denied: anything under a `deny` rule, paths a
configured rule already covers (the rule decides), sensitive files, symlinks
the policy refuses, ai-filesystem-access's own files, a volume root, your home
directory or a parent of it (`SCOPE_TOO_BROAD`), and moving or deleting a whole
directory. Files that do not exist return `NOT_FOUND` without asking.

See and take back temporary access:

```bash
ai-filesystem-access approvals grants
```

```bash
ai-filesystem-access approvals revoke --all
```

Turning ask mode off does not end access that you already approved; revoke it.

## Access that ends by itself

To give a folder or file for a limited time without waiting for a request, and
with ask mode on or off:

```bash
ai-filesystem-access permissions grant --client codex --path ~/Work/app --access read_only --for 30m
```

- At most 24 hours, and only `read_only`, `read_write_no_delete` or `read_write`.
- A folder includes everything in it; a file covers only that file. It must exist.
- Nothing is added to the configuration. `permissions list` and `approvals grants`
  show the access and when it ends; `approvals revoke <grant-id>` ends it sooner.
- It cannot override a rule. Where a rule already covers the path, the command is
  refused. Sensitive files, ai-filesystem-access's own files, a volume root and your
  home directory or a parent of it are refused as well.
- A second grant for the same path does not shorten the first; revoke that one.

Add `--max-changes` to stop a client that changes more than you expected:

```bash
ai-filesystem-access permissions grant --client codex --path ~/Work/app --access read_write --for 30m --max-changes 20
```

- Every file or folder that is created, changed, moved or deleted counts as one, also
  each entry inside a folder that is moved or deleted. Editing one file twice counts
  twice. Reading does not count.
- A request that needs more than is left is refused as a whole, before it changes
  anything (`CHANGE_LIMIT_REACHED`). When nothing is left, reading still works until the
  time is up.
- To allow more, run the command again: the new changes are added. With ask mode on,
  the client asks you for each further file instead.
- All running servers of a client share one count, and it survives a restart. A change
  that fails at the last moment can still be counted, so a client may get slightly
  fewer changes, never more.
- `approvals grants`, `permissions list` and `get_permissions` show how many are left.
- Releases up to 0.5.0 do not know the limit. They ignore such a grant, so it gives no
  access there.

What the client has read by then it keeps, and files it changed stay changed.

## Suggestions

```bash
ai-filesystem-access permissions suggest
```

lists existing folders that no rule covers and that a client asked for at least three
times in the last 30 days (`--min`, `--since`), with the `permissions grant` command for
each. It changes nothing. It never suggests sensitive locations, anything under a
`deny` rule, folders containing something you denied in that time, your home directory
or a parent of it, or access to delete or move.

The counts come from what the AI client asked for, and a client that was misled by a
file or web page can ask often. Decide by the folder, not by the number.

## Permission requests

`request_permission(path, access, reason)` records a request for
`read_only`, `read_write_no_delete` or `read_write` (never `custom` or
`full_access`). The user approves it with `ai-filesystem-access approvals approve <id>`,
which adds or updates the rule (with a config backup), or with `--for 2h` for
temporary access. For a single file the rule covers only that file. A `deny`
rule for the path is never replaced, and a volume root, the home directory or a
parent of it cannot be requested. Disable per client with
`allow_permission_requests: false`.

## Inspection

- `get_permissions` — the client's own rules, effective operations, approval
  triggers, symlink/hard-link policy, sensitive patterns and limits.
- `check_access(path, operation?)` — dry run with code, reason and governing rule.
- `get_file_info` — includes `allowed_operations` for that path.
- CLI: `ai-filesystem-access permissions list` and
  `ai-filesystem-access permissions check --client X --path P --operation O`.
