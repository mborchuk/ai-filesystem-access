# ADR-0005: stdio first, loopback HTTP second, no remote mode

Status: accepted (2026-11-29)

## Context
Local filesystem access does not need network exposure. Some clients only
speak Streamable HTTP. ChatGPT connectors require a public HTTPS endpoint.

## Decision
- stdio is the default; the client identity is the `--client` launch argument,
  fixed by the host configuration and never by tool arguments.
- Optional Streamable HTTP binds only loopback addresses (others refused),
  authenticates every request with a per-client bearer token (stored hashed),
  validates Host/Origin against DNS rebinding, and runs stateless so sessions
  cannot be shared across clients.
- No remote/OAuth mode; ChatGPT web connectors are documented as unsupported.

## Consequences
+ No network attack surface by default.
- ChatGPT web/desktop connectors cannot use ai-filesystem-access; Codex (stdio) is the
  supported OpenAI path.
- Stateless HTTP cannot send server→client requests (none are used).
