//! EMAIL-STYLE linter: the machine check for the `WyattAu` outbound email
//! standard (engineering-standards `docs/EMAIL-STYLE.md`, rules
//! `E1`..`E18`).
//!
//! Zero dependencies: every check is a hand-rolled char- or byte-class
//! test, because the character classes ARE the spec.
//!
//! ```no_run
//! use email_lint::{lint, Profile};
//!
//! let body = "Hello,\n\nI offer a fixed-price audit. Or reply \"audit\" \
//!             for the offer sheet.\n\nIf this is not for you, a one-word \
//!             \"no thanks\" and I will not follow up.\n\nWyatt\n\
//!             independent engineer";
//! let violations = lint(body, &Profile::cold());
//! assert!(violations.is_empty(), "clean body must pass: {violations:?}");
//! ```
//!
//! The API is two functions: [`lint`] for composed text (what a mail
//! provider receives), [`lint_file`] for stored drafts (it additionally
//! enforces the exactly-one-final-newline half of E7). Profiles carry the
//! EMAIL-STYLE §5 table; rule-id sets parsed from configs go through
//! [`parse_rule_ids`] and fail closed on an unknown id.

#![deny(missing_docs)]

mod checks;
mod profile;
mod rule;
mod violation;

use std::io;
use std::path::Path;

pub use profile::{Mode, Profile, ProfileKind, Recipients};
pub use rule::{parse_rule_ids, RuleId, RuleIdError};
pub use violation::Violation;

/// Lint composed email text against a profile. An empty result means the
/// text passes every enabled rule. Violations are sorted by byte offset.
#[must_use]
pub fn lint(text: &str, profile: &Profile) -> Vec<Violation> {
    checks::lint_text(text, profile)
}

/// Lint a stored draft file: [`lint`] plus the file half of E7 (the file
/// ends with exactly one newline).
///
/// # Errors
/// Returns any [`io::Error`] from reading `path`.
pub fn lint_file(path: &Path, profile: &Profile) -> io::Result<Vec<Violation>> {
    let text = std::fs::read_to_string(path)?;
    let mut out = checks::lint_text(&text, profile);
    let mut tail = Vec::new();
    checks::file_tail(&text, profile, &mut tail);
    out.extend(tail);
    for v in &mut out {
        v.line = checks::line_of(&text, v.offset);
    }
    out.sort_unstable_by_key(|v| (v.offset, v.rule));
    Ok(out)
}

/// The 1-based line of a byte offset, exposed for consumers that print
/// their own violation locations around partially linted texts.
#[must_use]
pub fn line_of(text: &str, offset: usize) -> usize {
    checks::line_of(text, offset)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    const CLEAN_COLD: &str = "Hello,\n\n\
         I am Wyatt, an independent researcher. I have just finished a UK \
         feasibility study of the diarista model: cleaners formalising as \
         micro-enterprises and selling day-rate cleaning to households. The \
         numbers are simple, and the UK category is nearly empty (about \
         1,200 firms, company-registry comparison, Dec 2026).\n\n\
         I would value ten minutes to compare notes - or reply \"report\" \
         for the two-page findings, free.\n\n\
         If this is not for you, a one-word \"no thanks\" and I will not \
         follow up.\n\n\
         Wyatt\nindependent researcher";

    const CLEAN_FULFIL: &str = "Hello,\n\nHere is the study as promised:\
         \nhttps://wyattau.com/research/diarista\n\n\
         Happy to hear where it lands against your own experience.\n\n\
         If you would rather not hear from me again, a one-word reply and \
         I will not follow up.\n\n\
         Wyatt\nindependent researcher";

    // ── the clean fixtures pass their profiles ──────────────────────────

    #[test]
    fn clean_cold_passes_cold_profile() {
        let vs = lint(CLEAN_COLD, &Profile::cold());
        assert!(vs.is_empty(), "clean cold body must pass: {vs:?}");
    }

    #[test]
    fn clean_fulfil_passes_fulfil_profile() {
        let vs = lint(CLEAN_FULFIL, &Profile::fulfil());
        assert!(vs.is_empty(), "clean fulfil body must pass: {vs:?}");
    }

    #[test]
    fn violations_carry_lines_and_sort_by_offset() {
        let body = "\u{00C3}\u{00A9} start\n\nplain text - then an em-dash \u{2014} end\n\nWyatt\nindependent researcher";
        let vs = lint(body, &Profile::reply());
        assert!(vs.len() >= 2, "{vs:?}");
        assert!(
            vs.windows(2).all(|w| w
                .first()
                .is_none_or(|a| w.get(1).is_none_or(|b| a.offset <= b.offset))),
            "violations must ascend by offset: {vs:?}"
        );
        let mojibake = vs.first().unwrap();
        assert_eq!(mojibake.rule, RuleId::E4);
        assert_eq!(mojibake.line, 1);
        let em = vs.last().unwrap();
        assert_eq!(em.rule, RuleId::E2);
        assert_eq!(em.line, 3);
    }

    // ── E1: the allowed set ─────────────────────────────────────────────

    #[test]
    fn e1_pound_sign_is_allowed_other_non_ascii_is_not() {
        let ok = lint(
            "The rate is £5 per hour.\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert!(ok.is_empty(), "£ must be allowed: {ok:?}");
        let bad = lint(
            "The caf\u{00E9} review.\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert_eq!(bad.first().unwrap().rule, RuleId::E1);
        assert!(bad.first().unwrap().message.contains("U+00E9"));
    }

    // ── E2/E5: dashes ───────────────────────────────────────────────────

    #[test]
    fn e2_em_dash_is_flagged_hyphen_minus_is_not() {
        let bad = lint("a \u{2014} b\n\nWyatt\nengineer", &Profile::reply());
        assert_eq!(bad.first().unwrap().rule, RuleId::E2);
        let ok = lint("a - b\n\nWyatt\nengineer", &Profile::reply());
        assert!(ok.is_empty(), "{ok:?}");
    }

    #[test]
    fn e5_en_dash_only_between_digits() {
        let ok = lint(
            "waves 3\u{2013}5 per week\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert!(ok.is_empty(), "numeric range en-dash must pass: {ok:?}");
        let bad = lint(
            "a good\u{2013}mood day\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert_eq!(bad.first().unwrap().rule, RuleId::E5);
    }

    // ── E3/E4: smart quotes and mojibake classes ────────────────────────

    #[test]
    fn e3_smart_quotes_are_flagged() {
        let bad = lint(
            "say \u{201C}hello\u{201D} to \u{2018}me\u{2019}\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert_eq!(bad.iter().filter(|v| v.rule == RuleId::E3).count(), 4);
        let ok = lint(
            "say \"hello\" to 'me'\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert!(ok.is_empty(), "{ok:?}");
    }

    #[test]
    fn e4_double_encoded_pairs_are_flagged() {
        // "café" double-decoded to "cafÃ©" and "â" to "Ã¢".
        let bad = lint(
            "the caf\u{00C3}\u{00A9} and the \u{00C3}\u{00A2} class\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        let e4: Vec<_> = bad.iter().filter(|v| v.rule == RuleId::E4).collect();
        assert_eq!(e4.len(), 2, "{bad:?}");
        assert!(e4.first().unwrap().message.contains("double-encoded"));
    }

    #[test]
    fn e4_replacement_bom_and_c1_controls_are_flagged() {
        for (name, text) in [
            ("replacement", "a \u{FFFD} b\n\nWyatt\nengineer"),
            ("bom", "\u{FEFF}Hello\n\nWyatt\nengineer"),
            ("c1", "a \u{0085} b\n\nWyatt\nengineer"),
        ] {
            let vs = lint(text, &Profile::reply());
            assert_eq!(vs.first().unwrap().rule, RuleId::E4, "{name}");
        }
    }

    // ── E6/E7: whitespace and tail ──────────────────────────────────────

    #[test]
    fn e6_trailing_whitespace_is_flagged() {
        let bad = lint("first line \nsecond\n\nWyatt\nengineer", &Profile::reply());
        assert_eq!(bad.first().unwrap().rule, RuleId::E6);
        assert_eq!(bad.first().unwrap().line, 1);
        let ok = lint("first line\nsecond\n\nWyatt\nengineer", &Profile::reply());
        assert!(ok.is_empty(), "{ok:?}");
    }

    #[test]
    fn e7_trailing_blank_lines_are_flagged() {
        let bad = lint("body\n\nWyatt\nengineer\n\n", &Profile::reply());
        assert_eq!(bad.first().unwrap().rule, RuleId::E7);
    }

    #[test]
    fn e7_file_form_requires_exactly_one_final_newline() {
        let dir = std::env::temp_dir().join(format!("email-lint-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.md");
        let bad = dir.join("bad.md");
        std::fs::write(&good, "body\n\nWyatt\nengineer\n").unwrap();
        std::fs::write(&bad, "body\n\nWyatt\nengineer").unwrap();
        let ok = lint_file(&good, &Profile::reply()).unwrap();
        assert!(ok.is_empty(), "{ok:?}");
        let vs = lint_file(&bad, &Profile::reply()).unwrap();
        assert_eq!(vs.first().unwrap().rule, RuleId::E7);
        assert!(vs.first().unwrap().message.contains("final newline"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // ── E8/E9: layout ───────────────────────────────────────────────────

    #[test]
    fn e8_html_tags_are_flagged_not_maths_or_addresses() {
        let bad = lint(
            "Hi\n\n<p>Signed up</p>\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert_eq!(bad.iter().filter(|v| v.rule == RuleId::E8).count(), 2);
        let ok = lint(
            "if x < 3 then y\n\nWyatt\nengineer <wyatt@example.com>",
            &Profile::reply(),
        );
        assert!(ok.is_empty(), "angle-bracket address must pass: {ok:?}");
    }

    #[test]
    fn e9_blank_line_and_indent_layout() {
        let double = lint("a\n\n\nb\n\nWyatt\nengineer", &Profile::reply());
        assert!(double
            .iter()
            .any(|v| v.rule == RuleId::E9 && v.message.contains("consecutive")));
        let leading = lint("\na\n\nWyatt\nengineer", &Profile::reply());
        assert!(leading
            .iter()
            .any(|v| v.message.contains("starts with a blank")));
        let indented = lint("a\n  continued\n\nWyatt\nengineer", &Profile::reply());
        assert!(indented
            .iter()
            .any(|v| v.message.contains("starts with whitespace")));
        let ok = lint("a\n\nb\n\nWyatt\nengineer", &Profile::reply());
        assert!(ok.is_empty(), "{ok:?}");
    }

    // ── E10: URL budget ─────────────────────────────────────────────────

    #[test]
    fn e10_one_url_in_cold_two_urls_flagged_fulfil_unlimited() {
        let one = lint(
            "see https://a.example\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert!(one.is_empty(), "{one:?}");
        let two = lint(
            "see https://a.example and https://b.example\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert_eq!(two.first().unwrap().rule, RuleId::E10);
        let many = lint(
            "https://a.example\nhttps://b.example\nhttps://c.example\n\nWyatt\nengineer",
            &Profile::fulfil(),
        );
        assert!(many.is_empty(), "fulfil is exempt: {many:?}");
    }

    // ── E11/E17: the signature block ────────────────────────────────────

    #[test]
    fn e11_four_line_signature_is_flagged() {
        let bad = lint(
            "body\n\nWyatt\nindependent engineer\nAcme Ltd\nLondon",
            &Profile::reply(),
        );
        assert_eq!(bad.first().unwrap().rule, RuleId::E11);
        let ok = lint("body\n\nWyatt\nindependent engineer", &Profile::reply());
        assert!(ok.is_empty(), "{ok:?}");
    }

    #[test]
    fn e17_signature_needs_name_and_role() {
        let no_role = lint("body\n\nWyatt\nmy company", &Profile::reply());
        assert!(no_role
            .iter()
            .any(|v| v.rule == RuleId::E17 && v.message.contains("role")));
        let no_name = lint("body\n\nHello there, engineer from Acme", &Profile::reply());
        assert!(no_name
            .iter()
            .any(|v| v.rule == RuleId::E17 && v.message.contains("name")));
    }

    // ── E12: the opt-out line and the modes ─────────────────────────────

    #[test]
    fn e12_required_in_cold_recommended_in_reply() {
        let body = "Hello\n\nSome text for you.\n\nWyatt\nindependent engineer";
        let cold = lint(body, &Profile::cold());
        assert!(cold.iter().any(|v| v.rule == RuleId::E12));
        let reply_check = lint(body, &Profile::reply());
        assert!(
            !reply_check.iter().any(|v| v.rule == RuleId::E12),
            "{reply_check:?}"
        );
        let reply_deny = lint(body, &Profile::reply().with_mode(Mode::Deny));
        assert!(
            reply_deny.iter().any(|v| v.rule == RuleId::E12),
            "{reply_deny:?}"
        );
    }

    // ── E13: the word cap boundary ──────────────────────────────────────

    #[test]
    fn e13_cap_boundary_at_150_and_151() {
        // The cap counts the whole body: "Hello" + blob + 3 signature
        // words. 146 + 4 = 150 passes, 147 + 4 = 151 fails.
        let at_cap = format!(
            "Hello\n\n{}\n\nWyatt\nindependent engineer",
            vec!["word"; 146].join(" ")
        );
        let over = format!(
            "Hello\n\n{}\n\nWyatt\nindependent engineer",
            vec!["word"; 147].join(" ")
        );
        let vs_ok = lint(&at_cap, &Profile::cold());
        assert!(!vs_ok.iter().any(|v| v.rule == RuleId::E13), "{vs_ok:?}");
        let vs_over = lint(&over, &Profile::cold());
        let e13 = vs_over.iter().find(|v| v.rule == RuleId::E13).unwrap();
        assert!(e13.message.contains("151 words"), "{}", e13.message);
    }

    // ── E14: one ask ────────────────────────────────────────────────────

    #[test]
    fn e14_cold_allows_one_ask_paragraph_two_or_zero_flagged() {
        let one = "Hello\n\nFacts about the study and its numbers.\n\n\
             I would value ten minutes - or reply \"report\" for the findings.\n\n\
             If this is not for you, a one-word \"no thanks\" and I will not follow up.\n\n\
             Wyatt\nindependent researcher";
        assert!(
            lint(one, &Profile::cold()).is_empty(),
            "{:?}",
            lint(one, &Profile::cold())
        );
        let two = "Hello\n\nCan you spare ten minutes?\n\n\
             Facts about the study.\n\n\
             Or reply \"report\" for the findings.\n\n\
             If this is not for you, a one-word \"no thanks\" and I will not follow up.\n\n\
             Wyatt\nindependent researcher";
        let vs = lint(two, &Profile::cold());
        assert!(
            vs.iter()
                .any(|v| v.rule == RuleId::E14 && v.message.contains("2 paragraphs")),
            "{vs:?}"
        );
        // Zero asks also fails in cold; the rule is off in reply.
        let zero = "Hello\n\nJust the findings you asked for, attached below.\n\nWyatt\nindependent researcher";
        assert!(lint(zero, &Profile::cold())
            .iter()
            .any(|v| v.rule == RuleId::E14));
        assert!(!lint(zero, &Profile::reply())
            .iter()
            .any(|v| v.rule == RuleId::E14));
    }

    // ── E15/E16: tone ───────────────────────────────────────────────────

    #[test]
    fn e15_caps_runs_over_two_words_are_flagged() {
        let bad = lint(
            "we ACT NOW BUY the study\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert!(bad.iter().any(|v| v.rule == RuleId::E15));
        let ok = lint(
            "the UK and HMRC rules\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert!(ok.is_empty(), "two caps words are fine: {ok:?}");
    }

    #[test]
    fn e16_us_forms_are_flagged_uk_forms_pass() {
        let bad = lint(
            "please organize the data\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert_eq!(bad.first().unwrap().rule, RuleId::E16);
        let ok = lint(
            "please organise the data\n\nWyatt\nengineer",
            &Profile::reply(),
        );
        assert!(ok.is_empty(), "{ok:?}");
    }

    // ── E18: jurisdiction ───────────────────────────────────────────────

    #[test]
    fn e18_fires_for_uk_when_no_opt_out_skips_when_unspecified() {
        let bare = "Hello\n\nSome text.\n\nWyatt\nindependent engineer";
        let uk = lint(bare, &Profile::reply().with_recipients(Recipients::Uk));
        assert!(uk
            .iter()
            .any(|v| v.rule == RuleId::E18 && v.message.contains("PECR")));
        let us = lint(bare, &Profile::reply().with_recipients(Recipients::Us));
        assert!(us.iter().any(|v| v.message.contains("CAN-SPAM")));
        let none = lint(bare, &Profile::reply());
        assert!(!none.iter().any(|v| v.rule == RuleId::E18));
        let with_opt_out = format!("{bare}\n\nPS: I will not follow up if you say no thanks.");
        let uk_ok = lint(
            &with_opt_out,
            &Profile::reply().with_recipients(Recipients::Uk),
        );
        assert!(!uk_ok.iter().any(|v| v.rule == RuleId::E18), "{uk_ok:?}");
    }

    // ── profiles: fail-closed configs ───────────────────────────────────

    #[test]
    fn restricted_rule_sets_apply_exactly() {
        let ids = parse_rule_ids("E2").unwrap();
        let p = Profile::cold().with_rules(&ids);
        let vs = lint("caf\u{00C3}\u{00A9} then dash \u{2014} end", &p);
        assert_eq!(vs.len(), 1, "only E2 runs: {vs:?}");
        assert_eq!(vs.first().unwrap().rule, RuleId::E2);
        let unknown = parse_rule_ids("E2,E99");
        assert!(unknown.is_err(), "unknown ids fail closed");
    }
}
