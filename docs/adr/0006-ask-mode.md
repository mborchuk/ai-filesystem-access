# ADR-0006: Ask mode — temporary, exact access approved on demand

Status: accepted (2026-12-24)

## Context
Default deny forces the user to predict every directory an AI client will
need, or to grant broad directories up front. `request_permission` helps, but
its approval adds a permanent rule and the client has to know to call it.

## Decision
- Opt-in per client: `ask_for_access: true`. The default stays deny.
- A request that **no configured rule covers** creates a pending approval
  request instead of a plain denial. Hard boundaries, `deny` rules, configured
  allow rules, the symlink policy and sensitive patterns are evaluated first,
  as if access had been approved; if they would still refuse, nothing is asked.
- The approval is a **grant** in `<state>/grants/`, not configuration. It names
  one client, one real path and one profile, and expires (`approvals.grant_ttl`,
  at most 24 h). It can also be single-use, or turned into a rule.
- Grants cover exactly one path. Only listing or searching a directory asks for
  the tree. Volume roots, the home directory and its parents are refused.
- Reading, writing and deleting are separate approvals.
- Configured rules win over grants, so a grant never widens a rule the user
  wrote. Several grants on one path add up, because each was approved.
- A grant is ignored when its path no longer resolves to itself (a component
  became a symlink), and a file grant never becomes a tree grant.
- Single-use grants are claimed by exclusively creating a marker file before
  anything is read or written, and given back only if the call stops to ask for another approval.
- Only the CLI, on an interactive terminal, creates grants (ADR-0004 stands).

## Consequences
+ Narrow permanent rules plus exceptions decided when they are needed.
+ Works with every MCP host; no tool arguments changed.
- The user needs a terminal, eased by `approvals watch`.
- Frequent prompts invite careless approval. Mitigations: identical requests are
  merged, a denial is remembered for `approvals.ttl`, pending requests are
  limited, and requests that cannot succeed are not shown.
- Approval through MCP elicitation is not implemented: the prompt would be drawn
  by the same application that runs the model.

## Update (2026-12-27): change limit
A timed grant can have a limit on changes (`--max-changes`). The count is a file with one
byte per change in the state directory. A server appends first and then checks the size,
so several servers together never allow more than the limit, without a lock that a crash
could leave behind. The price is that a change which would just have fitted can be
refused. The access is stored under another key, so releases that do not know the limit
ignore the grant instead of applying it without one.
