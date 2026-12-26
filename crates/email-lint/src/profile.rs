//! Profiles: which rules run, at which strictness, for which kind of
//! email (EMAIL-STYLE §5).

use crate::rule::RuleId;

/// The kind of email, from the standard's profile table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProfileKind {
    /// Cold outreach: word cap 150, opt-out required, one URL, one ask.
    #[default]
    Cold,
    /// A reply in an existing conversation: cap 200, opt-out recommended.
    Reply,
    /// A fulfilment (report/offer sheet delivery): cap 200, URLs exempt.
    Fulfil,
}

impl ProfileKind {
    /// Word cap for the kind (EMAIL-STYLE §5, E13).
    #[must_use]
    pub fn word_cap(self) -> usize {
        match self {
            ProfileKind::Cold => 150,
            ProfileKind::Reply | ProfileKind::Fulfil => 200,
        }
    }
}

/// Strictness. `Check` skips recommended-only rules; `Deny` makes them
/// violations (the strict mode of EMAIL-STYLE §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Recommended rules are advisory and do not fire.
    #[default]
    Check,
    /// Recommended rules fire (strict mode).
    Deny,
}

/// Recipient jurisdiction, driving E18. `Unspecified` skips E18.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Recipients {
    /// No jurisdiction claim: E18 does not run.
    #[default]
    Unspecified,
    /// United Kingdom: PECR regime.
    Uk,
    /// United States: CAN-SPAM regime.
    Us,
    /// Mixed or unknown: both regimes are honoured conservatively.
    Mixed,
}

/// How E12 (opt-out line) is enforced for a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OptOutPolicy {
    /// A missing opt-out line is always a violation.
    Required,
    /// A missing opt-out line violates only in [`Mode::Deny`].
    Recommended,
}

/// A lint profile: email kind, strictness, recipient jurisdiction, and
/// the enabled rule set (all rules unless restricted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Email kind; selects the §5 table row.
    pub kind: ProfileKind,
    /// Strictness mode.
    pub mode: Mode,
    /// Recipient jurisdiction; selects E18.
    pub recipients: Recipients,
    enabled: Vec<RuleId>,
}

impl Default for Profile {
    fn default() -> Self {
        Self::cold()
    }
}

impl Profile {
    /// The cold-outreach profile of EMAIL-STYLE §5: all rules, word cap
    /// 150, opt-out required, one URL, one ask, E18 off until a
    /// jurisdiction is set with [`Profile::with_recipients`].
    #[must_use]
    pub fn cold() -> Self {
        Self::new(ProfileKind::Cold)
    }

    /// The reply profile: cap 200, opt-out recommended, one URL, no
    /// single-ask rule.
    #[must_use]
    pub fn reply() -> Self {
        Self::new(ProfileKind::Reply)
    }

    /// The fulfilment profile: cap 200, opt-out recommended, URL budget
    /// unlimited, no single-ask rule.
    #[must_use]
    pub fn fulfil() -> Self {
        Self::new(ProfileKind::Fulfil)
    }

    fn new(kind: ProfileKind) -> Self {
        Self {
            kind,
            mode: Mode::Check,
            recipients: Recipients::Unspecified,
            enabled: RuleId::all().to_vec(),
        }
    }

    /// Set the strictness mode.
    #[must_use]
    pub fn with_mode(mut self, mode: Mode) -> Self {
        self.mode = mode;
        self
    }

    /// Set the recipient jurisdiction.
    #[must_use]
    pub fn with_recipients(mut self, recipients: Recipients) -> Self {
        self.recipients = recipients;
        self
    }

    /// Restrict the enabled rule set to exactly `rules`. Rule ids come
    /// from configs through [`parse_rule_ids`], which fails closed on an
    /// unknown id; duplicates are collapsed.
    #[must_use]
    pub fn with_rules(mut self, rules: &[RuleId]) -> Self {
        self.enabled = rules.to_vec();
        self.enabled.sort_unstable();
        self.enabled.dedup();
        self
    }

    /// Whether the rule runs for this profile.
    #[must_use]
    pub(crate) fn enabled(&self, rule: RuleId) -> bool {
        self.enabled.contains(&rule)
    }

    /// E12 policy for the profile kind.
    pub(crate) fn opt_out_policy(&self) -> OptOutPolicy {
        match self.kind {
            ProfileKind::Cold => OptOutPolicy::Required,
            ProfileKind::Reply | ProfileKind::Fulfil => OptOutPolicy::Recommended,
        }
    }

    /// Whether a rule currently firing is enforced (false means the rule
    /// fired but the mode softens it: the recommended-only case).
    pub(crate) fn enforces_recommended(&self) -> bool {
        self.mode == Mode::Deny
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn profile_table_matches_the_standard() {
        assert_eq!(Profile::cold().kind.word_cap(), 150);
        assert_eq!(Profile::reply().kind.word_cap(), 200);
        assert_eq!(Profile::fulfil().kind.word_cap(), 200);
        assert_eq!(Profile::cold().opt_out_policy(), OptOutPolicy::Required);
        assert_eq!(Profile::reply().opt_out_policy(), OptOutPolicy::Recommended);
        assert_eq!(
            Profile::fulfil().opt_out_policy(),
            OptOutPolicy::Recommended
        );
    }

    #[test]
    fn with_rules_restricts_fail_closed_parsed_sets() {
        let ids = crate::parse_rule_ids("E1,E4,E1").expect("known ids");
        let p = Profile::cold().with_rules(&ids);
        assert!(p.enabled(RuleId::E1) && p.enabled(RuleId::E4));
        assert!(!p.enabled(RuleId::E12));
        assert_eq!(p.enabled.iter().len(), 2, "duplicates collapsed");
    }

    #[test]
    fn defaults_are_check_mode_unspecified_recipients() {
        let p = Profile::cold();
        assert_eq!(p.mode, Mode::Check);
        assert_eq!(p.recipients, Recipients::Unspecified);
        assert!(!p.enforces_recommended());
    }
}
