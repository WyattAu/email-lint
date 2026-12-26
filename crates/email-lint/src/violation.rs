//! Violations: one finding, with rule id, line, and byte offset.

use std::fmt;

use crate::rule::RuleId;

/// One EMAIL-STYLE violation. `offset` is the byte offset into the text
/// passed to [`crate::lint`]; `line` is its 1-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// The rule that fired.
    pub rule: RuleId,
    /// 1-based line of the finding.
    pub line: usize,
    /// Byte offset of the finding in the linted text.
    pub offset: usize,
    /// Human-readable explanation.
    pub message: String,
}

impl Violation {
    pub(crate) fn new(rule: RuleId, offset: usize, message: impl Into<String>) -> Self {
        Self {
            rule,
            line: 1,
            offset,
            message: message.into(),
        }
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at line {} (offset {}): {}",
            self.rule, self.line, self.offset, self.message
        )
    }
}
