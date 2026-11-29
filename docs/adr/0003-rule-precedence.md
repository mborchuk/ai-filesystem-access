# ADR-0003: Rule precedence — deny wins, then most specific allow

Status: accepted (2026-11-29)

## Context
Overlapping rules must be deterministic and must never escalate privilege
accidentally.

## Decision
- Any matching `deny` rule denies (at and below its directory). Deeper allow
  rules cannot re-open a denied tree.
- Otherwise the deepest matching allow rule governs; inheritance is only from
  that single rule (no merging of ancestors' operations).
- Two rules for the same directory (different spellings) grant the
  intersection of their operations.
- Duplicate textual rules are a configuration error.
- Sensitive patterns are a separate layer that a broad grant never lifts;
  only `allow_sensitive` on the governing rule does.
- Hard boundaries (ai-filesystem-access's config/state) sit above all rules.

## Consequences
+ Easy to explain ("deny wins; otherwise the closest rule").
+ A narrower read_only rule inside a read_write tree restricts, and a narrower
  read_write rule inside a read_only tree expands — both explicit.
- To allow a small part of a denied tree, restructure the deny rule.
