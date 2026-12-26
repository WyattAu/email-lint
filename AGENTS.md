# AGENTS.md: email-lint agent contract

WyattAu estate crate (engineering-standards AGENTS.md + OMNI-CORE
invariants). The crate IS the machine check for EMAIL-STYLE
(`engineering-standards/docs/EMAIL-STYLE.md`, E1..E18); the two outreach
lanes (diarista-outreach, embedded-outreach) call it fail-closed before
any provider call.

## Non-negotiables

1. **Zero dependencies.** A lint for plain text has no regex engine, no
   serde stack, no parser. Character classes are hand-rolled; `str::get`
   replaces every index expression (the estate's indexing deny).
2. **Fail closed on configs.** Unknown rule ids in `parse_rule_ids` are
   `RuleIdError`s; a profile built from a config never half-applies.
3. **Rules mirror the standard, not the reverse.** A behavior change is
   an EMAIL-STYLE edit first (with rationale), then the crate change,
   then lane tests. The canon is engineering-standards; this crate is a
   projection with a test suite.
4. **The clean fixtures are contracts.** `CLEAN_COLD` and `CLEAN_FULFIL`
   in `src/lib.rs` model the lane templates; if a rule change breaks
   them, the rule is wrong until the standard says otherwise.
5. **No panic family.** `unwrap`/`expect`/`panic`/indexing are denied
   crate-wide (test modules may open the estate's standard allow block).

## Where the truth lives

| Concern | File |
|---|---|
| The standard (rules, rationale, profiles) | `engineering-standards/docs/EMAIL-STYLE.md` |
| Rule table + usage | `README.md` |
| Rule ids + fail-closed parsing | `src/rule.rs` |
| Profiles + §5 table | `src/profile.rs` |
| All checks | `src/checks.rs` |
| Bin (stdin/files, exit codes) | `src/main.rs` |

## Release

crates.io under `email-lint`; minor bumps are breaking while pre-1.0
(record in CHANGELOG). Remotes: Forgejo (canonical) + GitHub mirror;
`repo-lease acquire` before every Forgejo push.
