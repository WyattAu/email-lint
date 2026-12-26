# email-lint

The machine check for the WyattAu outbound email standard
(EMAIL-STYLE, `engineering-standards/docs/EMAIL-STYLE.md`, rules E1..E18).
Zero dependencies: every rule is a hand-rolled char- or byte-class test.

## Rules

| Id | Rule | Rationale |
|---|---|---|
| E1 | printable ASCII + tab + newline + `£` | renders identically everywhere; `£` carries UK money figures |
| E2 | no em-dash (U+2014/U+2015) | DOC-STYLE §1 carries into email |
| E3 | no smart quotes | the top mojibake source in composed mail |
| E4 | no mojibake classes | C1 controls, U+FFFD, U+FEFF, double-encoded `Ã©`/`Ã¢` pairs |
| E5 | en-dash only between digits | the one legitimate typographic use |
| E6 | no trailing whitespace | invisible in review, noisy in diffs |
| E7 | no trailing blank lines; draft files end with one newline | client-visible gaps above the footer |
| E8 | plain text only, no HTML tags | fragments render brokenly, trip spam filters |
| E9 | one blank line between paragraphs, flush lines | the only paragraph separator plain text has |
| E10 | one URL max (fulfilment exempt) | the cold email offers one thing to click |
| E11 | signature block at most 3 lines | name plus role is a signature, more is a banner |
| E12 | opt-out line (required in cold) | PECR reg 22; the `suppress` command keys on it |
| E13 | word cap (150 cold, 200 reply/fulfil) | the lane templates' test-enforced limit |
| E14 | exactly one ask paragraph (cold) | one decision point with one fulfilment route |
| E15 | no ALL-CAPS runs > 2 words | the shouting pattern |
| E16 | UK English (fixed high-confidence US-form list) | the estate writes UK English |
| E17 | sender identified: name plus role | PECR/CAN-SPAM identification duty |
| E18 | unsubscribe mechanism for UK/US recipients | PECR reg 22 / CAN-SPAM 15 U.S.C. 7705 |

## API

```rust
use email_lint::{lint, lint_file, parse_rule_ids, Mode, Profile, Recipients};

let violations = lint(body_text, &Profile::cold());
let strict = Profile::cold().with_mode(Mode::Deny);
let uk = Profile::cold().with_recipients(Recipients::Uk);
let only_char_rules = Profile::cold().with_rules(&parse_rule_ids("E1,E2,E4,E5")?);
let file_violations = lint_file(std::path::Path::new("drafts/01-x.md"), &Profile::cold())?;
```

`lint` judges composed text (what the provider receives). `lint_file`
adds the file half of E7: a stored draft ends with exactly one newline.
Rule-id lists parsed from configs fail closed: an unknown id is a
`RuleIdError`, never a silently skipped rule.

## Profiles (EMAIL-STYLE §5)

| Profile | Word cap (E13) | Opt-out (E12) | URL budget (E10) | Single ask (E14) |
|---|---|---|---|---|
| `Profile::cold()` | 150 | required | 1 | required |
| `Profile::reply()` | 200 | recommended | 1 | off |
| `Profile::fulfil()` | 200 | recommended | unlimited | off |

`Mode::Deny` makes recommended rules violations. E18 runs once a
jurisdiction is set with `Recipients::Uk`/`Us`/`Mixed`; the kit footer
(`outreachkit::send::compliance_footer`) supplies the postal address and
unsubscribe route at send time.

## Bin

```bash
email-lint [--profile cold|reply|fulfil] [--deny] \
           [--recipients uk|us|mixed|none] [FILE...]
```

No FILE (or `-`) means stdin. Exit codes: 0 clean, 1 violations, 2 usage
error. Findings print as `FILE:line: [E4] message`.

## Enforcement

`diarista-outreach` and `embedded-outreach` call `lint` before any
provider call and abort the draft with the rule ids printed (fail-closed
send gate; EMAIL-STYLE §5). Oracle: `cargo test -p email-lint`.

## License

Apache-2.0.
