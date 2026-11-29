# ADR-0002: Physical path resolution and identity-based rule matching

Status: accepted (2026-11-29)

## Context
String-prefix checks are wrong (`/work-evil` vs `/work`), and even
`realpath`-then-check is defeated by case-insensitive names, Unicode
normalization aliases, symlinks and races.

## Decision
1. Validate input syntax (control/bidi chars, Windows device/UNC/ADS/short names).
2. Resolve physically, one component at a time with `lstat`; apply `..` to the
   real parent; record every symlink traversed ("hops").
3. Match rules by **file identity** (`os.SameFile`: dev+inode / volume+index) of
   each existing component; for not-yet-existing names, compare NFC names, with
   case folding only for deny rules on case-insensitive platforms.
4. Operate through an `os.Root` opened at the governing rule's directory,
   verified by identity, and verify the identity of the object actually opened.

## Consequences
+ Case, Unicode and symlink aliases of an existing directory are the same rule.
+ Races are detected (identity mismatch) or confined (`os.Root`).
- A few extra `lstat` calls per request (negligible for local use).
- Symlinks above the configured directories are followed (needed for e.g.
  macOS `/tmp`), which assumes those are administrator-controlled.
