# Installation

## 1. Install the binary

Requires Go 1.27+ to build (no runtime dependencies).

Quickest:

```bash
go install github.com/mborchuk/ai-filesystem-access/cmd/files-mcp@latest   # installs to $(go env GOPATH)/bin
```

From source:

```bash
git clone https://github.com/mborchuk/ai-filesystem-access.git && cd ai-filesystem-access
make build                      # produces ./bin/files-mcp
sudo install -m 0755 bin/files-mcp /usr/local/bin/files-mcp   # or any directory on PATH
```

Cross-compile: `GOOS=linux GOARCH=amd64 make build`, `GOOS=windows GOARCH=amd64 make build`.
Prebuilt binaries are not published; install with `go install github.com/mborchuk/ai-filesystem-access/cmd/files-mcp@v0.1.1` or build from the tag.

Verify: `files-mcp version`.

## 2. Create the configuration

```bash
files-mcp init                  # default-deny config, private (0700/0600) directory
files-mcp config path           # where config, state and audit live
```

## 3. Grant filesystem permissions

```bash
files-mcp clients add claude-desktop
files-mcp permissions grant --client claude-desktop --path ~/Work --access read_write
files-mcp permissions grant --client claude-desktop --path ~/Work/secrets --access deny
files-mcp permissions check --client claude-desktop --path ~/Work/x.md --operation write
files-mcp permissions list
```

Grants that increase privileges ask for confirmation in an interactive terminal.

## 4. Configure the AI client

```bash
files-mcp setup claude-desktop             # show the entry
files-mcp setup claude-desktop --apply     # merge it (backup + preview + confirm)
files-mcp setup claude-code                # prints the `claude mcp add` command
files-mcp setup kiro | kiro-cli | codex | generic
```

`--apply` is offered only for JSON-file platforms (Claude Desktop, Kiro IDE).
It backs up the existing file, keeps all other settings and servers, refuses
to overwrite an existing server name without `--replace`, and can be undone
with `files-mcp setup <platform> --rollback`. Restart the AI application.
Platform-specific notes: PLATFORMS.md.

## 5. Check

```bash
files-mcp doctor                # read-only diagnostics
files-mcp audit list            # after the client has made calls
```

## Starting and stopping

stdio servers are started and stopped by the AI application. The loopback
HTTP server runs in the foreground (`files-mcp serve --transport http`) and
stops on Ctrl-C/SIGTERM; run it under launchd/systemd if needed, bound to
127.0.0.1 only.

## Updating

Replace the binary and restart the AI applications. Configuration is
versioned (`version: 1`); future schema changes will include a migration
command that writes a backup first. Run `files-mcp config validate` after
upgrading.

## Uninstalling

Remove the server entry from each AI client (or `files-mcp setup <platform>
--rollback` if you used `--apply`), delete the binary, and optionally delete
the configuration directory shown by `files-mcp config path`.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Every call returns `CLIENT_UNKNOWN` | The `--client` id in the AI client config has no entry: `files-mcp clients add <id>` |
| Every call returns `CONFIG_INVALID` | `files-mcp config validate`; on Unix also `chmod 600` the file and `chmod 700` its directory |
| `NO_MATCHING_RULE` | Grant the directory; check the path really resolves where you think (`files-mcp permissions check`) |
| `SYMLINK_DENIED` | A symlink inside the authorized tree; set `security.symlinks: follow_within_scope` or use the real path |
| `HARDLINK_DENIED` | e.g. pnpm stores; set `security.hard_links: allow` if acceptable |
| `SENSITIVE_PATH` on a harmless file | Add a `sensitive.exceptions` entry, or `allow_sensitive` on the rule |
| `APPROVAL_REQUIRED` | Run the command shown in the error in a terminal, then let the AI retry |
| Server doesn't appear in the app | Absolute `command` path? App restarted? See the app's MCP log |
| Non-default config location | Add `--config <path>` to the server args or set `FILES_MCP_CONFIG` in the server env |
