# ADR-0001: Go and the official MCP Go SDK

Status: accepted (2026-11-29)

## Context
The service needs safe path handling under concurrent modification, cross-platform
behaviour (macOS, Linux, Windows), simple installation, a small dependency set
and a mature MCP implementation.

## Options
| | TypeScript/Node | Python | Go | Rust |
|---|---|---|---|---|
| MCP SDK | Official, most mature | Official, mature | Official (v1.8.0), maintained with Google | Official (rmcp), younger |
| Traversal-safe file API | None built in (realpath + check is racy) | None built in (`dir_fd` partial, POSIX only) | **`os.Root`**: descriptor-relative, symlink-checked, Unix + Windows | `cap-std` (third-party) |
| Packaging | Node runtime + node_modules | Interpreter + venv | Single static binary | Single binary |
| Dependency footprint | Large | Medium | Small (SDK, yaml, x/text) | Medium |

## Decision
Go 1.27 with `github.com/modelcontextprotocol/go-sdk` v1.8.0, `go.yaml.in/yaml/v3`
and `golang.org/x/text` (Unicode normalization/case folding). No other direct
dependencies.

## Consequences
+ The core TOCTOU defence (`os.Root`) is in the standard library and maintained
  by the Go team on every target OS.
+ One binary per OS/arch; trivial client configuration (`command` + `args`).
- Go's `os.Root` does not block mount-point crossing on Linux (documented).
- Contributors need Go rather than the more common TypeScript.
