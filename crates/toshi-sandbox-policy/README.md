# toshi-sandbox-policy

Zero-OS sandbox path validation, glob matching, APFS path folding, read/write
policy evaluation, and child environment hygiene helpers.

This crate enforces `#![forbid(unsafe_code)]`, targets Rust 1.93 (edition 2024),
and has no OS or `libc` dependencies. Its only dependency is `sha2`
(`default-features = false`) for deterministic read-list digests.

## Modules

- Crate root: path and proxy URL validators (`proxy_port`, `env_path`,
  `host_path`, `path_spec`, `absolute`, `clean`), APFS folding helpers,
  `MatchMode`, `Form`, `Rule`, `Denies`, `RootedReadRules`,
  `ExactWriteExceptions`, `RootedWriteRules`, `LexicalList`,
  `LexicalDenies`, `LexicalReadPolicy`, `read_lists_digest`, and
  `within_writable_roots_lexical`.
- `glob`: pure path glob matching (`path_matches`) and lexical path folding
  (`fold_path`, `is_scheme`).
- `env_hygiene`: dangerous execution variable, secret-name, and session
  environment filters.

Dual-licensed under Apache-2.0 or MIT.
