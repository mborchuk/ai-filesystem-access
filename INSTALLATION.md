# Installation

## One-click install for Claude Desktop (0.4.0 and newer)

1. Download `ai-filesystem-access_<version>.mcpb` from the
   [latest release](https://github.com/mborchuk/ai-filesystem-access/releases/latest).
   One file works on macOS, Windows and Linux.
2. Open it, or drag it onto **Settings → Extensions** in Claude Desktop.
3. Choose the folders: **Read-only folders** the AI may only look at, and **Read
   and write folders** where it may also create and change files. It cannot delete
   files in either, and everything outside them is denied.

There is no configuration file and no command line tool with this install, so it
has no approvals, ask mode or separate rules per client. For those, use the
steps below instead.

**If a `config.yaml` exists**, it is the policy and the folders chosen in the app
are ignored. The extension is the client `desktop-extension`; add it with
`ai-filesystem-access clients add desktop-extension` and grant it folders.

The binaries are not signed by Apple or Microsoft, so the system may ask you to
confirm the first start.

## 1. Install the binary

Pick one. The result is the same single `ai-filesystem-access` binary with no
runtime dependencies.

### Homebrew (macOS and Linux)

```bash
brew install mborchuk/tap/ai-filesystem-access
```

It installs the prebuilt binary described in option A and checks its SHA-256.
Upgrade with `brew upgrade ai-filesystem-access`, then restart your AI clients. If
you installed the binary by hand before, remove that copy
(`sudo rm /usr/local/bin/ai-filesystem-access`) and run `ai-filesystem-access setup`
for your client again, so it starts the Homebrew one.

### Option A — prebuilt binary (recommended, no Go needed)

Every [release](https://github.com/mborchuk/ai-filesystem-access/releases) has
archives for macOS, Linux and Windows on `amd64` (Intel/AMD) and `arm64`
(Apple Silicon, ARM), a `SHA256SUMS` file, and a GitHub build-provenance
attestation for each archive.

| OS | Intel/AMD | ARM |
|---|---|---|
| macOS | `ai-filesystem-access_<version>_darwin_amd64.tar.gz` | `..._darwin_arm64.tar.gz` |
| Linux | `..._linux_amd64.tar.gz` | `..._linux_arm64.tar.gz` |
| Windows | `..._windows_amd64.zip` | `..._windows_arm64.zip` |

**macOS and Linux:**

```bash
VERSION=0.5.0
OS=$(uname -s | tr '[:upper:]' '[:lower:]')                     # darwin or linux
ARCH=$(uname -m); case "$ARCH" in x86_64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; esac
NAME=ai-filesystem-access_${VERSION}_${OS}_${ARCH}
BASE=https://github.com/mborchuk/ai-filesystem-access/releases/download/v${VERSION}

curl -fsSLO "$BASE/$NAME.tar.gz"
curl -fsSLO "$BASE/SHA256SUMS"
grep " $NAME.tar.gz\$" SHA256SUMS | shasum -a 256 -c -          # must print: OK
tar -xzf "$NAME.tar.gz"
sudo install -m 0755 "$NAME/ai-filesystem-access" /usr/local/bin/ai-filesystem-access
ai-filesystem-access version
```

**Windows (PowerShell):**

```powershell
$Version = "0.5.0"
$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
$Name = "ai-filesystem-access_${Version}_windows_${Arch}"
$Base = "https://github.com/mborchuk/ai-filesystem-access/releases/download/v$Version"

Invoke-WebRequest "$Base/$Name.zip" -OutFile "$Name.zip"
Invoke-WebRequest "$Base/SHA256SUMS" -OutFile SHA256SUMS
$Expected = ((Select-String -Path SHA256SUMS -Pattern " $Name.zip$").Line -split "\s+")[0]
if ((Get-FileHash "$Name.zip" -Algorithm SHA256).Hash.ToLower() -ne $Expected) { throw "checksum mismatch" }
Expand-Archive "$Name.zip" -DestinationPath "$env:LOCALAPPDATA\Programs" -Force
& "$env:LOCALAPPDATA\Programs\$Name\ai-filesystem-access.exe" version
```

Use the full path to `ai-filesystem-access.exe` in AI client configurations, or
add its folder to your `PATH`.

**Verify where a binary came from (optional, any OS)** — proves the archive was
built by this repository's release workflow from the release tag:

```bash
gh attestation verify "$NAME.tar.gz" --repo mborchuk/ai-filesystem-access
```

Notes:

- Replace `VERSION` with the release you want; the
  [latest release](https://github.com/mborchuk/ai-filesystem-access/releases/latest) is listed on GitHub.
- The binaries are not signed or notarized by Apple or Microsoft. A file
  downloaded with `curl` runs as is. If you download an archive with a browser,
  macOS may block it: remove the quarantine flag with
  `xattr -d com.apple.quarantine /usr/local/bin/ai-filesystem-access`, and
  Windows SmartScreen may ask you to confirm the first run.
- Releases before 0.2.2 have no prebuilt binaries.

### Option B — `go install` (Go 1.27.5 or newer)

```bash
go install github.com/mborchuk/ai-filesystem-access/cmd/ai-filesystem-access@latest   # installs to $(go env GOPATH)/bin
```

### Option C — build from source (Go 1.27.5 or newer)

```bash
git clone https://github.com/mborchuk/ai-filesystem-access.git && cd ai-filesystem-access
make build                      # produces ./bin/ai-filesystem-access
sudo install -m 0755 bin/ai-filesystem-access /usr/local/bin/ai-filesystem-access   # or any directory on PATH
```

Cross-compile: `GOOS=linux GOARCH=amd64 make build`, `GOOS=windows GOARCH=amd64 make build`;
`scripts/package.sh vX.Y.Z` builds every release archive into `dist/`.

Verify: `ai-filesystem-access version`.

## 2. Create the configuration

```bash
ai-filesystem-access init                  # default-deny config, private (0700/0600) directory
ai-filesystem-access config path           # where config, state and audit live
```

## 3. Grant filesystem permissions

```bash
ai-filesystem-access clients add claude-desktop
ai-filesystem-access permissions grant --client claude-desktop --path ~/Work --access read_write
ai-filesystem-access permissions grant --client claude-desktop --path ~/Work/secrets --access deny
ai-filesystem-access permissions check --client claude-desktop --path ~/Work/x.md --operation write
ai-filesystem-access permissions list
```

Grants that increase privileges ask for confirmation in an interactive terminal.

## 4. Configure the AI client

```bash
ai-filesystem-access setup claude-desktop             # show the entry
ai-filesystem-access setup claude-desktop --apply     # merge it (backup + preview + confirm)
ai-filesystem-access setup claude-code                # prints the `claude mcp add` command
ai-filesystem-access setup kiro | kiro-cli | codex | cursor | vscode | windsurf | gemini-cli | generic
```

`--apply` is offered only for JSON-file platforms (Claude Desktop, Kiro IDE,
Cursor, Windsurf, Gemini CLI).
It backs up the existing file, keeps all other settings and servers, refuses
to overwrite an existing server name without `--replace`, and can be undone
with `ai-filesystem-access setup <platform> --rollback`. Restart the AI application.
Platform-specific notes: PLATFORMS.md.

## 5. Check

```bash
ai-filesystem-access doctor                # read-only diagnostics
ai-filesystem-access audit list            # after the client has made calls
```

## Starting and stopping

stdio servers are started and stopped by the AI application. The loopback
HTTP server runs in the foreground (`ai-filesystem-access serve --transport http`) and
stops on Ctrl-C/SIGTERM; run it under launchd/systemd if needed, bound to
127.0.0.1 only.

## Updating

Replace the binary and restart the AI applications. Configuration is
versioned (`version: 1`); future schema changes will include a migration
command that writes a backup first. Run `ai-filesystem-access config validate` after
upgrading.

### Upgrading from files-mcp 0.1.x

The project was renamed in 0.2.0. Your policy and audit log carry over:

1. Install the new binary (`ai-filesystem-access`) as above.
2. Move the configuration directory (optional but recommended; until then the
   old one is used with a warning):
   ```bash
   ai-filesystem-access config migrate
   ```
3. In every AI client, change the server's `command` from `.../files-mcp` to
   `.../ai-filesystem-access` (keep `args`). For CLI-managed clients, remove
   and re-add the server, e.g. `claude mcp remove files --scope user` then the
   `claude mcp add` command from `ai-filesystem-access setup claude-code`.
4. Restart the AI clients, then run `ai-filesystem-access doctor`.
5. Rename `FILES_MCP_CONFIG` / `FILES_MCP_STATE_DIR` in your environment to
   `AI_FILESYSTEM_ACCESS_CONFIG` / `AI_FILESYSTEM_ACCESS_STATE_DIR` (the old
   names still work for now), and remove the old `files-mcp` binary.

## Uninstalling

Remove the server entry from each AI client (or `ai-filesystem-access setup <platform>
--rollback` if you used `--apply`), delete the binary, and optionally delete
the configuration directory shown by `ai-filesystem-access config path`.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Every call returns `CLIENT_UNKNOWN` | The `--client` id in the AI client config has no entry: `ai-filesystem-access clients add <id>` |
| Every call returns `CONFIG_INVALID` | `ai-filesystem-access config validate`; on Unix also `chmod 600` the file and `chmod 700` its directory |
| `NO_MATCHING_RULE` | Grant the directory; check the path really resolves where you think (`ai-filesystem-access permissions check`) |
| `SYMLINK_DENIED` | A symlink inside the authorized tree; set `security.symlinks: follow_within_scope` or use the real path |
| `HARDLINK_DENIED` | e.g. pnpm stores; set `security.hard_links: allow` if acceptable |
| `SENSITIVE_PATH` on a harmless file | Add a `sensitive.exceptions` entry, or `allow_sensitive` on the rule |
| `APPROVAL_REQUIRED` | Run the command shown in the error in a terminal, then let the AI retry |
| Server doesn't appear in the app | Absolute `command` path? App restarted? See the app's MCP log |
| Non-default config location | Add `--config <path>` to the server args or set `AI_FILESYSTEM_ACCESS_CONFIG` in the server env |
