# Changelog

All notable changes. Format: newest first; the crate is pre-1.0, so a
minor bump may carry breaking changes (cargo treats 0.x minors as
breaking on crates.io).

## 0.1.0 (2026-12-26)

First release: the E1..E18 rule set of EMAIL-STYLE
(engineering-standards `docs/EMAIL-STYLE.md`), the `lint`/`lint_file`
API, the cold/reply/fulfil profiles with the `deny` strict mode, the
fail-closed `parse_rule_ids` config parser, and the thin bin (stdin or
files, exit 1 on violations, 2 on usage errors). Zero dependencies.
