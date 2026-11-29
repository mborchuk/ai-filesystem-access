# ADR-0004: Out-of-band, single-use, bound approvals

Status: accepted (2026-11-29)

## Context
Destructive operations may need a human decision. An AI-generated
"confirmed: yes" string is worthless as approval. Interactive MCP features
(elicitation) are not supported uniformly by hosts and are rendered by the
same application that relays the model's calls.

## Decision
- The server creates a pending request and returns `APPROVAL_REQUIRED` with an id.
- The human runs `ai-filesystem-access approvals approve <id>`, which requires an
  interactive terminal and a typed `yes`; no bypass flag exists.
- Approval is bound by SHA-256 to client, operation, resolved paths and
  parameters; single use (atomic claim by rename); expires after `approvals.ttl`.
- The store lives in a hard boundary.
- Permission requests (`request_permission`) use the same store and CLI.

## Consequences
+ Works identically for every MCP host.
- Requires switching to a terminal.
- A same-user agent with its own shell and a pseudo-terminal could approve its
  own requests (documented limitation; mitigate in the agent's own sandbox).
- Future: MCP elicitation could be added as an *additional* signal, not a replacement.
