# Development

Requirements: Go 1.27.5+ (see `go.mod`). `make vuln` fetches govulncheck on demand.

```bash
make build        # bin/ai-filesystem-access
make test         # all tests
make race         # all tests with the race detector
make vet          # go vet for the host, linux and windows
make lint         # vet + gofmt check
make vuln         # govulncheck
make schemas      # regenerate docs/mcp-tools.schema.json after changing tool I/O
make cross        # release binaries for all platforms
```

## Layout

```
cmd/ai-filesystem-access/          entry point
internal/config/        schema, validation, load/save, hot reload
internal/pathsec/       input validation, physical resolution, identity
internal/policy/        authorization engine, profiles, sensitive patterns
internal/fsops/         filesystem engine (every operation)
internal/audit/         audit log
internal/approval/      approval store, temporary grants
internal/mcpserver/     MCP tools, stdio + loopback HTTP transports
internal/cli/           CLI commands
internal/platform/      per-platform client configuration
internal/glob/          ** glob matching
internal/testenv/       synthetic temp-dir environments for tests
tests/integration/      permissions, MCP protocol, HTTP, real-binary e2e, schema snapshot
tests/security/         adversarial tests
config/examples/        validated example configurations
packaging/              MCP bundle manifest and MCP Registry entry
docs/demo/              README demo; remake it with make.py when the prompts change
scripts/                release packaging
docs/adr/               architecture decision records
```

## Tests

- **Unit**: next to each package (`go test ./internal/...`).
- **Integration**: `tests/integration` — profiles, nested rules, client
  isolation, hot reload, MCP discovery/invocation/validation, oversized
  payloads, cancellation, HTTP auth, real-binary stdio e2e.
- **Security**: `tests/security` and `internal/fsops/toctou_test.go`. TOCTOU
  races are simulated deterministically with a test-only hook
  (`fsops.SetTestHook`, compiled only into tests).

Test rules: only `t.TempDir()` trees with synthetic files (use
`internal/testenv`); never touch real user data; set `HOME` to a temp dir when
code under test inspects platform configs.

## Manual testing against a client

Create a throwaway config (mode 0600) that grants a temp directory, then point
a client at `bin/ai-filesystem-access serve --client test --config <that file>`. The MCP
Inspector works too:
`npx @modelcontextprotocol/inspector bin/ai-filesystem-access serve --client test --config <file>`.

## Adding a tool

1. Implement it in `internal/fsops` with the standard prologue
   (`begin` → `resolveAuthorize` → `openScope` → verify → `end`).
2. Map it to an `Operation` in `internal/policy/ops.go` (and profiles) if new.
3. Register it in `internal/mcpserver/server.go` with accurate annotations.
4. Add permission and security tests; run `make schemas`; update MCP_TOOLS.md.

## Releasing

1. On a `release/vX.Y.Z` branch, bump `VERSION` in `Makefile`, `Version` in
   `internal/mcpserver/server.go` and the README status line, and date the
   `CHANGELOG.md` entry. Open a pull request and merge it when CI is green.
2. Tag the merge commit (`git tag -a vX.Y.Z <sha>`, push the tag; only
   maintainers can create `v*` tags) and publish a GitHub release titled
   `vX.Y.Z`.
3. Publishing the release runs `.github/workflows/release.yml`, which builds
   every archive with `scripts/package.sh`, creates build-provenance
   attestations and attaches the archives and `SHA256SUMS` to the release. To
   rebuild an existing release's binaries, run the workflow by hand
   (`gh workflow run release.yml -f tag=vX.Y.Z`). It also builds the one-click
   bundle (`.mcpb`) from `packaging/mcpb/` and `server.json` from
   `packaging/registry/`. Do not rebuild a release that is already in the MCP
   Registry: its entry contains the bundle's checksum.
4. Install the `.mcpb` in Claude Desktop and read a file with it. Then list the
   release in the MCP Registry: `gh workflow run publish-registry.yml -f
   tag=vX.Y.Z`. A listed version cannot be replaced.
5. Update the Homebrew tap: run `./update.sh X.Y.Z` in `mborchuk/homebrew-tap` and
   open a pull request there.
