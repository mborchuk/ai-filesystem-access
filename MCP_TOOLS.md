# MCP tools

The authoritative input/output JSON Schemas (draft 2020-12) are generated from
the code into [`docs/mcp-tools.schema.json`](docs/mcp-tools.schema.json); a
test fails if they drift. All tools return `structuredContent` matching their
output schema.

Server: `ai-filesystem-access`, protocol versions 2024-11-05 … 2026-07-28 (negotiated by
the official Go SDK v1.8.0). Capabilities: `tools`. Server instructions tell
the model to call `get_permissions` first, use `expected_sha256`, and how the
approval flow works.

## Common behaviour

- **Paths**: absolute, `~/…`, or relative to the client's base directory.
  Results report the real (resolved) path.
- **Validation**: arguments are validated against the input schema; unknown
  properties, missing required fields and wrong types are rejected before the
  handler runs.
- **Errors**: tool results with `isError: true` and a JSON text body:
  `{"error": {"code": "…", "message": "…", "details": {…}}}`. Error messages
  never contain file contents.
- **Limits**: see CONFIGURATION.md (`limits`). Payload maximums below are defaults.

### Error codes

| Code | Category | Meaning |
|---|---|---|
| `CONFIG_INVALID`, `CLIENT_UNKNOWN`, `CLIENT_DISABLED` | authorization | Policy unavailable or client not permitted |
| `NO_MATCHING_RULE` | authorization | Default deny |
| `SCOPE_TOO_BROAD` | authorization | A volume root, the home directory or a parent of it cannot be requested |
| `DENIED_BY_USER` | authorization | The user recently denied this access request; do not ask again |
| `DENIED_BY_RULE` | authorization | A deny rule covers the path |
| `OPERATION_NOT_PERMITTED` | authorization | Profile lacks the operation |
| `SENSITIVE_PATH` | authorization | Sensitive pattern not granted / laundering attempt |
| `SYMLINK_DENIED` | authorization | Path traverses a symlink inside the client's scope |
| `HARDLINK_DENIED` | authorization | Multiply-linked file under `hard_links: deny` |
| `HARD_BOUNDARY` | authorization | ai-filesystem-access's own config/state |
| `POLICY_BOUNDARY` | authorization | Tree contains differently governed entries; rule roots can't be deleted/moved |
| `APPROVAL_REQUIRED` | approval | User approval needed; `details.approval_id`, `details.command`. If `details.access` is present (ask mode), repeat the call without `approval_id` after approval |
| `APPROVAL_INVALID` | approval | Unknown, unapproved, denied, expired, used or mismatched approval |
| `INVALID_PATH`, `PATH_NOT_ABSOLUTE`, `INVALID_ARGUMENT` | validation | Bad input |
| `CHANGE_LIMIT_REACHED` | authorization | The temporary access has too few changes left (`--max-changes`); nothing was changed by this request |
| `AUDIT_UNAVAILABLE` | authorization | `audit.required` is set and the request could not be recorded |
| `FILE_TOO_LARGE`, `LIMIT_EXCEEDED` | validation | Limits |
| `NOT_FOUND`, `ALREADY_EXISTS`, `NOT_A_FILE`, `NOT_A_DIRECTORY`, `IS_A_DIRECTORY`, `DIRECTORY_NOT_EMPTY` | filesystem | |
| `SPECIAL_FILE`, `BINARY_CONTENT`, `EDIT_NO_MATCH`, `EDIT_AMBIGUOUS` | filesystem | |
| `CONCURRENT_MODIFICATION`, `HASH_MISMATCH` | concurrency | Object changed between check and use / since read |
| `SYMLINK_LOOP`, `REPARSE_POINT_DENIED`, `CROSS_DEVICE`, `OS_PERMISSION_DENIED`, `IO_ERROR`, `TIMEOUT` | filesystem | |

## Tool annotations

Every tool declares all four MCP behaviour hints as explicit booleans, so hosts
can decide when to ask the user before a call. A test
(`TestMCPToolAnnotationsAreComplete`) fails if a hint is missing.

| Tools | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
|---|---|---|---|---|
| list_directory, read_file, read_multiple_files, search_files, search_content, get_file_info, get_file_hash, get_permissions, check_access, get_audit_summary | true | false | true | false |
| create_file, request_permission | false | false | false | false |
| create_directory | false | false | true | false |
| write_file | false | true | true | false |
| edit_file, copy_file, move_file, rename_file, delete_file | false | true | false | false |

`openWorldHint` is false everywhere: the server never reaches the network.
`copy_file` is destructive because `overwrite: true` replaces a file.

## Read tools

| Tool | Required permission | Inputs (required **bold**) | Output |
|---|---|---|---|
| `list_directory` | `list` (+`metadata` for entry details) | **path**, max_entries | entries[name, path, type, size, modified, restricted], total, truncated |
| `read_file` | `read` | **path**, encoding (`text`\|`base64`), offset, length, start_line, line_count | content, encoding, size, sha256 (whole-file reads), offset, bytes_read, truncated, start_line, total_lines, modified |
| `read_multiple_files` | `read` per file | **paths** (≤50) | results[path, file\|error] |
| `search_files` | `search` | **path**, **pattern** (glob, `**`), exclude[], include_directories, max_results, max_depth, case_insensitive | root, matches[], stats{visited, skipped_denied, skipped_symlinks, truncated, truncated_by} |
| `search_content` | `search` + `read` per file | **path**, **query** (≤1024), regex (RE2), case_insensitive, include[], exclude[], max_results, max_depth | matches[path, line, column, text≤300], files_searched, files_skipped, stats |
| `get_file_info` | `metadata` | **path** (final symlink not followed) | type, size, mode, modified, hard_links, symlink_target, sensitive_matches, allowed_operations |
| `get_file_hash` | `read` | **path** | algorithm (`sha256`), hash, size, modified |
| `get_permissions` | — (own client only) | — | client, enabled, default_access, base_directory, rules[], rule_precedence, symlinks, hard_links, sensitive_patterns, limits, notes |
| `check_access` | — (own client only) | **path**, operation | allowed, code, reason, exists and resolved_path (left out without access), governing_rule, allowed_operations, approval_may_be_required_for, can_ask_user |

Security notes: listings show denied/sensitive entries as `restricted` with
no details; searches skip denied subtrees and never follow symlinks; content
search skips binary (NUL in first 8 KiB), oversized and sensitive files.

## Write tools

| Tool | Required permission | Inputs (required **bold**) | Behaviour |
|---|---|---|---|
| `create_file` | `create_file` (+`create_directory` for parents) | **path**, **content**, encoding, create_parents | `O_EXCL`; never overwrites (`ALREADY_EXISTS`) |
| `write_file` | `write` (existing) / `create_file` (new) | **path**, **content**, encoding, expected_sha256, create_parents, approval_id | Atomic temp+rename, preserves mode; optional optimistic check; trigger `overwrite` |
| `edit_file` | `edit` | **path**, **edits**[{old_text, new_text, replace_all}] (≤100), expected_sha256, dry_run | UTF-8 only; each `old_text` must match once unless `replace_all`; all-or-nothing; returns diff and hashes; no approval trigger |
| `create_directory` | `create_directory` | **path**, parents | `parents: true` is idempotent |
| `copy_file` | `read` (source) + `copy` (destination) (+`write` to overwrite) | **source**, **destination**, overwrite, create_parents, approval_id | Regular files only, ≤ `max_hash_bytes`; trigger `overwrite` |
| `move_file` | `move` (source, destination, every entry) + `create_file`/`create_directory` (destination) | **source**, **destination**, approval_id | Never overwrites; refuses trees with nested rules/sensitive/protected entries; triggers `move`, `bulk` of the source's and the destination's rule |
| `rename_file` | `rename` (source and new name) | **path**, **new_name** (single component), approval_id | Same directory; never overwrites |
| `delete_file` | `delete` (every entry) | **path**, recursive, approval_id | Removes links not targets; rule roots refused; triggers `delete`, `recursive_delete`, `bulk` |

Maximum payloads (defaults): `content` 10 MiB after decoding; `edits` 100;
`paths` 50; patterns 512 bytes each, 100 per search; query 1024 bytes; path 4096 bytes.

## Administrative tools (self-service, unprivileged)

| Tool | Inputs | Behaviour |
|---|---|---|
| `request_permission` | **path**, **access** (`read_only`\|`read_write_no_delete`\|`read_write`), **reason** (≤500) | Records a pending request (`request_id`); changes nothing until the user runs `ai-filesystem-access approvals approve <id>`. Requests for protected locations are refused. |
| `get_audit_summary` | hours (≤720) | Counts by operation/decision and the 20 most recent denials — only the caller's own events |

There are deliberately **no** tools to change configuration, approve
requests, execute programs, change permissions (chmod) or create links.
