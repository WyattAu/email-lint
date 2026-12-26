//! Rule identifiers for the EMAIL-STYLE standard
//! (engineering-standards `docs/EMAIL-STYLE.md`, rows E1..E18).
//!
//! Parsing rule ids from consumer configs is fail-closed: an unknown id
//! is a [`RuleIdError`], never a silently skipped rule.

use std::fmt;

/// One EMAIL-STYLE rule. `as_str` gives the canonical id used in the
/// standard, in violation output, and in consumer configs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleId {
    /// Allowed character set: printable ASCII, tab, newline, `£`.
    E1,
    /// No em-dash (U+2014, U+2015).
    E2,
    /// No smart quotes.
    E3,
    /// No mojibake classes (C1 controls, U+FFFD, U+FEFF, double-encoded pairs).
    E4,
    /// En-dash (U+2013) only between ASCII digits.
    E5,
    /// No trailing whitespace on a line.
    E6,
    /// No trailing blank lines; draft files end with exactly one newline.
    E7,
    /// Plain text only: no HTML tags.
    E8,
    /// One blank line between paragraphs; no leading blank or indented lines.
    E9,
    /// One URL maximum (cold and reply; fulfilment exempt).
    E10,
    /// Signature block at most three lines.
    E11,
    /// Opt-out line present.
    E12,
    /// Word cap respected.
    E13,
    /// Exactly one ask paragraph (cold profile).
    E14,
    /// No ALL-CAPS run longer than two words.
    E15,
    /// UK English: fixed high-confidence US-form list banned.
    E16,
    /// Sender identified in the signature (name plus role).
    E17,
    /// Unsubscribe mechanism present for UK/US recipients.
    E18,
}

impl RuleId {
    /// Every rule, in id order. Profiles enable all of these unless a
    /// consumer restricts the set with [`crate::Profile::with_rules`].
    #[must_use]
    pub fn all() -> &'static [RuleId] {
        &ALL
    }

    /// The canonical id string ("E1".."E18").
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RuleId::E1 => "E1",
            RuleId::E2 => "E2",
            RuleId::E3 => "E3",
            RuleId::E4 => "E4",
            RuleId::E5 => "E5",
            RuleId::E6 => "E6",
            RuleId::E7 => "E7",
            RuleId::E8 => "E8",
            RuleId::E9 => "E9",
            RuleId::E10 => "E10",
            RuleId::E11 => "E11",
            RuleId::E12 => "E12",
            RuleId::E13 => "E13",
            RuleId::E14 => "E14",
            RuleId::E15 => "E15",
            RuleId::E16 => "E16",
            RuleId::E17 => "E17",
            RuleId::E18 => "E18",
        }
    }

    /// Parse one id. Unknown ids are errors: configs fail closed
    /// (EMAIL-STYLE §5), they never half-apply.
    ///
    /// # Errors
    /// Returns [`RuleIdError`] when `s` is not a valid rule id.
    pub fn parse(s: &str) -> Result<RuleId, RuleIdError> {
        Self::all()
            .iter()
            .find(|r| r.as_str().eq_ignore_ascii_case(s))
            .copied()
            .ok_or_else(|| RuleIdError { got: s.to_owned() })
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

static ALL: [RuleId; 18] = [
    RuleId::E1,
    RuleId::E2,
    RuleId::E3,
    RuleId::E4,
    RuleId::E5,
    RuleId::E6,
    RuleId::E7,
    RuleId::E8,
    RuleId::E9,
    RuleId::E10,
    RuleId::E11,
    RuleId::E12,
    RuleId::E13,
    RuleId::E14,
    RuleId::E15,
    RuleId::E16,
    RuleId::E17,
    RuleId::E18,
];

/// An unknown rule id in a consumer config. The lint refuses to run a
/// config it cannot fully honour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleIdError {
    /// The token that is not a rule id.
    pub got: String,
}

impl fmt::Display for RuleIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown rule id {:?} (valid: E1..E18)", self.got)
    }
}

impl std::error::Error for RuleIdError {}

/// Parse a comma-separated rule-id list ("E1,E4,E12"). Whitespace around
/// tokens is tolerated; any unknown token is a [`RuleIdError`] naming it.
///
/// # Errors
/// Returns [`RuleIdError`] on the first token that is not a rule id.
pub fn parse_rule_ids(spec: &str) -> Result<Vec<RuleId>, RuleIdError> {
    spec.split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(RuleId::parse)
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn ids_are_ordered_and_complete() {
        let all = RuleId::all();
        assert_eq!(all.len(), 18);
        assert_eq!(all.first().copied(), Some(RuleId::E1));
        assert_eq!(all.last().copied(), Some(RuleId::E18));
        for (i, r) in all.iter().enumerate() {
            assert_eq!(r.as_str(), format!("E{}", i + 1));
        }
    }

    #[test]
    fn parse_known_ids() {
        assert_eq!(RuleId::parse("E4"), Ok(RuleId::E4));
        assert_eq!(RuleId::parse("e4"), Ok(RuleId::E4));
        assert_eq!(
            parse_rule_ids("E1, E4,E12"),
            Ok(vec![RuleId::E1, RuleId::E4, RuleId::E12])
        );
        assert_eq!(parse_rule_ids(""), Ok(Vec::new()));
    }

    #[test]
    fn unknown_ids_fail_closed() {
        let err = RuleId::parse("E19").unwrap_err();
        assert_eq!(err.got, "E19");
        assert!(err.to_string().contains("unknown rule id"));
        assert_eq!(RuleId::parse("X1").unwrap_err().got, "X1");
        // The whole config is rejected, not the unknown subset.
        assert!(parse_rule_ids("E1,E99").is_err());
    }
}
