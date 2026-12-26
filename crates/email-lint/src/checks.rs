//! The rule implementations (EMAIL-STYLE E1..E18).
//!
//! Everything here is hand-rolled char- and byte-class checking: a lint
//! for plain text does not need a regex engine, and the character classes
//! ARE the spec.

use crate::profile::{OptOutPolicy, Profile, Recipients};
use crate::rule::RuleId;
use crate::violation::Violation;

// ── helpers ─────────────────────────────────────────────────────────────

/// `(byte offset, char)` pairs: the only safe way to walk a `&str` with
/// random access under the estate's indexing deny.
type Chars = Vec<(usize, char)>;

fn char_list(text: &str) -> Chars {
    text.char_indices().collect()
}

/// ASCII-folded copy for marker scanning. Only ASCII letters are folded
/// (each one byte), so byte offsets in the copy match `text` exactly.
fn fold(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii() {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect()
}

/// All case-insensitive ASCII matches of `needle` in `hay`, as byte
/// offsets in `hay`. Non-ASCII bytes never match ASCII needles, so this
/// is safe on arbitrary text.
fn find_ci_all(hay: &str, needle: &str) -> Vec<usize> {
    let (hb, nb) = (hay.as_bytes(), needle.as_bytes());
    if nb.is_empty() || nb.len() > hb.len() {
        return Vec::new();
    }
    let last = hb.len() - nb.len();
    (0..=last)
        .filter(|&i| {
            hb.iter()
                .skip(i)
                .zip(nb.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
        .collect()
}

fn contains_ci(hay: &str, needle: &str) -> bool {
    !find_ci_all(hay, needle).is_empty()
}

/// 1-based line of a byte offset.
pub(crate) fn line_of(text: &str, offset: usize) -> usize {
    text.char_indices()
        .take_while(|(p, _)| *p < offset)
        .filter(|&(_, c)| c == '\n')
        .count()
        + 1
}

/// `(start offset, line)` for every line; `text.split('\n')` offsets
/// tracked by hand so violations can name the line.
fn lines(text: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for part in text.split('\n') {
        out.push((start, part));
        start += part.len() + 1;
    }
    out
}

/// Paragraphs as `(offset of first line, lines)`; blank lines separate.
fn paragraphs(text: &str) -> Vec<(usize, Vec<&str>)> {
    let mut out: Vec<(usize, Vec<&str>)> = Vec::new();
    let mut cur: Option<(usize, Vec<&str>)> = None;
    for (off, line) in lines(text) {
        if line.trim().is_empty() {
            if let Some(p) = cur.take() {
                out.push(p);
            }
        } else {
            match &mut cur {
                None => cur = Some((off, vec![line])),
                Some((_, ls)) => ls.push(line),
            }
        }
    }
    if let Some(p) = cur {
        out.push(p);
    }
    out
}

/// The trailing block of non-empty lines (the signature block, E11).
/// The offset points at the block's first non-empty line.
fn signature(text: &str) -> (usize, Vec<&str>) {
    let mut ls = lines(text);
    // Drop the artifact empty line(s) a trailing newline creates; only a
    // real blank line separates the body from the signature.
    while ls.last().is_some_and(|(_, l)| l.trim().is_empty()) {
        ls.pop();
    }
    let after_blank = ls
        .iter()
        .rposition(|(_, l)| l.trim().is_empty())
        .map_or(0, |p| p + 1);
    let sig: Vec<(usize, &str)> = ls
        .iter()
        .skip(after_blank)
        .filter(|&(_, l)| !l.trim().is_empty())
        .copied()
        .collect();
    let off = sig.first().map_or(0, |&(o, _)| o);
    (off, sig.into_iter().map(|(_, l)| l).collect())
}

/// `(offset, word)` runs of non-whitespace.
fn words(text: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut cur: Option<usize> = None;
    for (i, c) in text.char_indices() {
        if c.is_whitespace() {
            if let Some(s) = cur.take() {
                if let Some(w) = text.get(s..i) {
                    out.push((s, w));
                }
            }
        } else if cur.is_none() {
            cur = Some(i);
        }
    }
    if let Some(s) = cur {
        if let Some(w) = text.get(s..) {
            out.push((s, w));
        }
    }
    out
}

// ── character rules (E1..E5): one precedence pass ───────────────────────

fn is_allowed(c: char) -> bool {
    c == '\n' || c == '\t' || c == '\u{00A3}' || ('\u{0020}'..='\u{007E}').contains(&c)
}

fn characters(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    let cs = char_list(text);
    let mut i = 0usize;
    while let Some(&(off, c)) = cs.get(i) {
        let next = cs.get(i + 1).map(|&(_, ch)| ch);
        // E4 double-encoded pairs take precedence: flag the pair once at
        // the lead char and step past both.
        let pair = (c == '\u{00C2}' || c == '\u{00C3}')
            && next.is_some_and(|n| ('\u{0080}'..='\u{00BF}').contains(&n));
        if pair && profile.enabled(RuleId::E4) {
            let code = next.map_or(String::from("?"), |n| format!("{:04X}", n as u32));
            out.push(Violation::new(
                RuleId::E4,
                off,
                format!("double-encoded pair (U+{code} follows U+00C2/U+00C3): mojibake class"),
            ));
            i += 2;
            continue;
        }
        let (rule, msg) =
            if ('\u{0080}'..='\u{009F}').contains(&c) || c == '\u{FFFD}' || c == '\u{FEFF}' {
                (
                    RuleId::E4,
                    format!(
                        "mojibake character U+{:04X} (C1 control, replacement char or BOM)",
                        c as u32
                    ),
                )
            } else if c == '\u{2014}' || c == '\u{2015}' {
                (
                    RuleId::E2,
                    format!(
                        "em-dash U+{:04X}: use a colon, comma, parenthesis or hyphen-minus",
                        c as u32
                    ),
                )
            } else if matches!(
                c,
                '\u{2018}' | '\u{2019}' | '\u{201C}' | '\u{201D}' | '\u{201A}' | '\u{201E}'
            ) {
                (
                    RuleId::E3,
                    format!("smart quote U+{:04X}: use a straight quote", c as u32),
                )
            } else if c == '\u{2013}' {
                let prev_digit = i
                    .checked_sub(1)
                    .and_then(|p| cs.get(p))
                    .is_some_and(|&(_, ch)| ch.is_ascii_digit());
                let next_digit = next.is_some_and(|n| n.is_ascii_digit());
                if prev_digit && next_digit {
                    i += 1;
                    continue;
                }
                (
                    RuleId::E5,
                    "en-dash outside a numeric range: use a hyphen-minus".into(),
                )
            } else if !is_allowed(c) {
                (
                    RuleId::E1,
                    format!(
                    "U+{:04X} outside the allowed set (printable ASCII, tab, newline, pound sign)",
                    c as u32
                ),
                )
            } else {
                i += 1;
                continue;
            };
        if profile.enabled(rule) {
            out.push(Violation::new(rule, off, msg));
        }
        i += 1;
    }
}

// ── layout rules (E6..E10) ──────────────────────────────────────────────

fn trailing_whitespace(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    if !profile.enabled(RuleId::E6) {
        return;
    }
    for (off, line) in lines(text) {
        if line.ends_with(' ') || line.ends_with('\t') {
            out.push(Violation::new(
                RuleId::E6,
                off + line.len(),
                "line ends with whitespace",
            ));
        }
    }
}

fn bounded_tail(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    if !profile.enabled(RuleId::E7) {
        return;
    }
    if text.ends_with("\n\n") || text == "\n" {
        out.push(Violation::new(
            RuleId::E7,
            text.len(),
            "body ends with blank line(s); a stored draft ends with exactly one newline",
        ));
    }
}

/// File-level E7 half: a draft file ends with exactly one newline.
/// The trailing-blank half lives in `bounded_tail` and also runs here.
pub(crate) fn file_tail(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    bounded_tail(text, profile, out);
    if !profile.enabled(RuleId::E7) {
        return;
    }
    if !text.ends_with('\n') {
        out.push(Violation::new(
            RuleId::E7,
            text.len(),
            "draft file has no final newline (EMAIL-STYLE E7: exactly one)",
        ));
    }
}

fn html(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    if !profile.enabled(RuleId::E8) {
        return;
    }
    let cs = char_list(text);
    for (at, &(off, c)) in cs.iter().enumerate() {
        if c != '<' {
            continue;
        }
        let mut after = at + 1;
        if cs.get(after).is_some_and(|&(_, ch)| ch == '/') {
            after += 1;
        }
        let Some(&(_, first)) = cs.get(after) else {
            continue;
        };
        if !first.is_ascii_alphabetic() {
            continue;
        }
        // Tag name, then the rest of the opening span on the same line.
        let mut m = 1usize;
        while let Some(&(_, ch)) = cs.get(after + m) {
            if ch.is_ascii_alphanumeric() || ch == '-' {
                m += 1;
            } else {
                break;
            }
        }
        let name_len = m;
        let mut has_close = false;
        let mut has_mail = false;
        let mut scan = after + name_len;
        while scan < cs.len() && scan - (after + name_len) <= 200 {
            match cs.get(scan) {
                Some(&(_, '>')) => {
                    has_close = true;
                    break;
                }
                Some(&(_, '\n')) | None => break,
                Some(&(_, '@')) => has_mail = true,
                Some(_) => {}
            }
            scan += 1;
        }
        if has_close && !has_mail {
            let name: String = cs
                .iter()
                .skip(after)
                .take(name_len)
                .map(|&(_, ch)| ch)
                .collect();
            out.push(Violation::new(
                RuleId::E8,
                off,
                format!("HTML tag <{name}>: plain text only"),
            ));
        }
    }
}

fn layout(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    if !profile.enabled(RuleId::E9) {
        return;
    }
    let ls = lines(text);
    if ls.first().is_some_and(|&(_, l)| l.trim().is_empty()) {
        out.push(Violation::new(
            RuleId::E9,
            0,
            "body starts with a blank line",
        ));
    }
    let mut blanks = 0usize;
    for (off, line) in &ls {
        if line.trim().is_empty() {
            blanks += 1;
            if blanks >= 2 {
                out.push(Violation::new(
                    RuleId::E9,
                    *off,
                    "two or more consecutive blank lines",
                ));
            }
        } else {
            blanks = 0;
            if line.starts_with(' ') || line.starts_with('\t') {
                out.push(Violation::new(
                    RuleId::E9,
                    *off,
                    "line starts with whitespace",
                ));
            }
        }
    }
}

fn url_budget(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    if !profile.enabled(RuleId::E10) || profile.kind == crate::profile::ProfileKind::Fulfil {
        return;
    }
    let mut hits = find_ci_all(text, "https://");
    hits.extend(find_ci_all(text, "http://"));
    hits.sort_unstable();
    hits.dedup();
    if hits.len() > 1 {
        let second = hits.get(1).copied().unwrap_or(0);
        out.push(Violation::new(
            RuleId::E10,
            second,
            format!(
                "body carries {} URLs; a cold or reply email carries one",
                hits.len()
            ),
        ));
    }
}

// ── required elements (E11, E12, E17, E18) and tone (E13..E16) ──────────

const OPT_OUT_MARKERS: [&str; 9] = [
    "unsubscribe",
    "opt out",
    "opt-out",
    "no thanks",
    "not follow up",
    "won't follow up",
    "reply stop",
    "stop receiving",
    "no longer",
];

fn opt_out(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    if !profile.enabled(RuleId::E12) {
        return;
    }
    let f = fold(text);
    let present = OPT_OUT_MARKERS.iter().any(|m| contains_ci(&f, m));
    if present {
        return;
    }
    match profile.opt_out_policy() {
        OptOutPolicy::Required => out.push(Violation::new(
            RuleId::E12,
            0,
            "no opt-out line: a cold email carries a working opt-out sentence",
        )),
        OptOutPolicy::Recommended if profile.enforces_recommended() => {
            out.push(Violation::new(
                RuleId::E12,
                0,
                "no opt-out line (recommended in this profile; strict mode)",
            ));
        }
        OptOutPolicy::Recommended => {}
    }
}

fn word_cap(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    if !profile.enabled(RuleId::E13) {
        return;
    }
    let cap = profile.kind.word_cap();
    let n = words(text)
        .iter()
        .filter(|&(_, w)| w.chars().any(char::is_alphanumeric))
        .count();
    if n > cap {
        out.push(Violation::new(
            RuleId::E13,
            0,
            format!("body is {n} words; the cap for this profile is {cap}"),
        ));
    }
}

fn is_ask_paragraph(para: &str) -> bool {
    const STARTERS: [&str; 10] = [
        "reply",
        "book",
        "schedule",
        "grab",
        "get in touch",
        "let me know",
        "take a look",
        "if useful",
        "would you",
        "up for",
    ];
    let f = fold(para);
    if f.contains('?') {
        return true;
    }
    let mut s = f.trim_start();
    for lead in ["or ", "and ", "so ", "then "] {
        if let Some(rest) = s.strip_prefix(lead) {
            s = rest.trim_start();
        }
    }
    if STARTERS.iter().any(|m| s.starts_with(m)) {
        return true;
    }
    ["reply \"", "let me know", "get in touch"]
        .iter()
        .any(|m| f.contains(m))
}

fn single_ask(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    if !profile.enabled(RuleId::E14) || profile.kind != crate::profile::ProfileKind::Cold {
        return;
    }
    let asks: Vec<usize> = paragraphs(text)
        .into_iter()
        .filter(|(_, ls)| ls.iter().any(|l| is_ask_paragraph(l)))
        .map(|(off, _)| off)
        .collect();
    if asks.len() > 1 {
        let second = asks.get(1).copied().unwrap_or(0);
        out.push(Violation::new(
            RuleId::E14,
            second,
            format!(
                "{} paragraphs carry ask markers; a cold email makes one ask",
                asks.len()
            ),
        ));
    } else if asks.is_empty() {
        out.push(Violation::new(
            RuleId::E14,
            0,
            "no ask paragraph: a cold email makes exactly one ask",
        ));
    }
}

fn caps_runs(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    if !profile.enabled(RuleId::E15) {
        return;
    }
    let mut run = 0usize;
    let mut run_start = 0usize;
    for (off, w) in words(text) {
        let clean = w.trim_matches(|c: char| !c.is_alphanumeric());
        let caps = clean.chars().count() >= 2 && clean.chars().all(char::is_uppercase);
        if caps {
            if run == 0 {
                run_start = off;
            }
            run += 1;
        } else {
            run = 0;
        }
        if run == 3 {
            out.push(Violation::new(
                RuleId::E15,
                run_start,
                "three or more consecutive ALL-CAPS words",
            ));
        }
    }
}

const US_FORMS: [&str; 33] = [
    "organize",
    "organized",
    "organizing",
    "organization",
    "organizations",
    "color",
    "colors",
    "colored",
    "favor",
    "favors",
    "favorite",
    "favorites",
    "behavior",
    "behaviors",
    "recognize",
    "recognized",
    "analyze",
    "analyzed",
    "apologize",
    "apologized",
    "fulfill",
    "fulfilled",
    "fulfillment",
    "fulfillments",
    "canceled",
    "canceling",
    "traveling",
    "gray",
    "defense",
    "offense",
    "liter",
    "liters",
    "center",
];

fn uk_english(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    if !profile.enabled(RuleId::E16) {
        return;
    }
    let f = fold(text);
    for form in US_FORMS {
        for off in find_ci_all(&f, form) {
            let before = off.checked_sub(1).and_then(|p| f.as_bytes().get(p));
            let after = f.as_bytes().get(off + form.len());
            let word_edge = |b: Option<&u8>| b.is_none_or(|b| !b.is_ascii_alphabetic());
            if word_edge(before) && word_edge(after) {
                out.push(Violation::new(
                    RuleId::E16,
                    off,
                    format!("US form {form:?}: the estate writes UK English"),
                ));
            }
        }
    }
}

const ROLE_MARKERS: [&str; 13] = [
    "researcher",
    "engineer",
    "founder",
    "director",
    "consultant",
    "developer",
    "manager",
    "owner",
    "analyst",
    "designer",
    "specialist",
    "scientist",
    "cto",
];

fn signature_block(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    let (off, sig) = signature(text);
    if profile.enabled(RuleId::E11) && sig.len() > 3 {
        out.push(Violation::new(
            RuleId::E11,
            off,
            format!("signature block is {} lines; at most three", sig.len()),
        ));
    }
    if !profile.enabled(RuleId::E17) {
        return;
    }
    if sig.is_empty() {
        out.push(Violation::new(
            RuleId::E17,
            text.len(),
            "no signature block",
        ));
        return;
    }
    let first = sig.first().copied().unwrap_or("").trim();
    let name_like = first.len() >= 2
        && first.chars().count() <= 40
        && first
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '\'' | '-' | '&'))
        && !first.ends_with('.');
    if !name_like {
        out.push(Violation::new(
            RuleId::E17,
            off,
            "signature does not start with a short sender name",
        ));
    }
    let f = fold(&sig.join("\n"));
    if !ROLE_MARKERS.iter().any(|m| contains_ci(&f, m)) {
        out.push(Violation::new(
            RuleId::E17,
            off,
            "signature carries no role line (name plus role identifies the sender)",
        ));
    }
}

fn unsub_mechanism(text: &str, profile: &Profile, out: &mut Vec<Violation>) {
    if !profile.enabled(RuleId::E18) || profile.recipients == Recipients::Unspecified {
        return;
    }
    let f = fold(text);
    let present =
        contains_ci(&f, "unsubscribe") || OPT_OUT_MARKERS.iter().any(|m| contains_ci(&f, m));
    if !present {
        let regime = match profile.recipients {
            Recipients::Uk => "PECR",
            Recipients::Us => "CAN-SPAM",
            _ => "PECR/CAN-SPAM",
        };
        out.push(Violation::new(
            RuleId::E18,
            0,
            format!("no opt-out or unsubscribe route in the body; {regime} requires one on the sent email (the kit footer supplies it at send time)"),
        ));
    }
}

// ── entry point ─────────────────────────────────────────────────────────

/// Run every rule the profile enables over `text`; violations are sorted
/// by byte offset. Empty result: the text passes.
pub(crate) fn lint_text(text: &str, profile: &Profile) -> Vec<Violation> {
    let mut out = Vec::new();
    characters(text, profile, &mut out);
    trailing_whitespace(text, profile, &mut out);
    bounded_tail(text, profile, &mut out);
    html(text, profile, &mut out);
    layout(text, profile, &mut out);
    url_budget(text, profile, &mut out);
    signature_block(text, profile, &mut out);
    opt_out(text, profile, &mut out);
    word_cap(text, profile, &mut out);
    single_ask(text, profile, &mut out);
    caps_runs(text, profile, &mut out);
    uk_english(text, profile, &mut out);
    unsub_mechanism(text, profile, &mut out);
    for v in &mut out {
        v.line = line_of(text, v.offset);
    }
    out.sort_unstable_by_key(|v| (v.offset, v.rule));
    out
}
