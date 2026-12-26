# email-lint

The EMAIL-STYLE linter for WyattAu outbound email (rules `E1`..`E18`):
zero dependencies, fail-closed config parsing, cold/reply/fulfil profiles.
The crate lives at [crates/email-lint](crates/email-lint); its
[README](crates/email-lint/README.md) is the full document. The standard
it enforces is `engineering-standards/docs/EMAIL-STYLE.md`.

Oracle: `cargo test -p email-lint`. Enforcement: the diarista-outreach and
embedded-outreach lanes call it before any provider call.

Apache-2.0.
