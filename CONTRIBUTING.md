# Contributing

1. Discuss security-relevant changes (path handling, policy, approvals,
   transports) in an issue first. Report vulnerabilities privately (SECURITY.md).
2. Keep the engine vendor-neutral: no platform-specific logic in
   `fsops`/`policy`/`pathsec`.
3. Never add code execution, shell access, chmod or link creation to the MCP
   surface. New tools must authorize through `policy.Snapshot.Decide`.
4. Every change to authorization or path handling needs tests in
   `tests/security` (attack) and `tests/integration` (expected behaviour).
5. Run `make lint race vuln` (and `make schemas` if tool I/O changed) before a
   pull request. CI runs on Linux, macOS and Windows.
6. Avoid new dependencies; justify and pin any addition.
7. Update MCP_TOOLS.md, PERMISSIONS.md, CONFIGURATION.md, SECURITY.md
   (limitations) and CHANGELOG.md as relevant.

## How changes reach `main`

`main` accepts changes only through pull requests; nobody, including
maintainers, can push to it directly.

- Work on a branch (e.g. `fix/short-name`) and open a pull request.
- The four CI checks must pass — `test (ubuntu-latest)`, `test (macos-latest)`,
  `test (windows-latest)` and `vuln` — and the branch must be up to date with
  `main` ("Update branch" on the pull request).
- Review conversations must be resolved. History stays linear: pull requests
  are squash- or rebase-merged.
- Release tags (`v*`) are created by maintainers only and can never be moved or
  deleted.
- GitHub Actions are limited to GitHub-owned actions pinned to a full commit
  SHA. Workflow runs from outside contributors wait for a maintainer's approval.
