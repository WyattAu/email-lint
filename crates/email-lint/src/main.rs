//! The email-lint bin: lint draft files or stdin, exit nonzero on any
//! violation (fail closed). Usage:
//!
//! ```text
//! email-lint [--profile cold|reply|fulfil] [--deny]
//!            [--recipients uk|us|mixed|none] [FILE...]
//! ```
//!
//! No FILE (or `-`) means stdin. Exit codes: 0 clean, 1 violations,
//! 2 usage error.

use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use email_lint::{lint, lint_file, Mode, Profile, Recipients};

fn usage() -> ExitCode {
    eprintln!(
        "usage: email-lint [--profile cold|reply|fulfil] [--deny] \
         [--recipients uk|us|mixed|none] [FILE...]  ('-' or no FILE = stdin)"
    );
    ExitCode::from(2)
}

fn recipients_of(s: &str) -> Option<Recipients> {
    match s {
        "none" => Some(Recipients::Unspecified),
        "uk" => Some(Recipients::Uk),
        "us" => Some(Recipients::Us),
        "mixed" => Some(Recipients::Mixed),
        _ => None,
    }
}

fn profile_of(kind: &str, deny: bool, recipients: Option<Recipients>) -> Option<Profile> {
    let base = match kind {
        "cold" => Profile::cold(),
        "reply" => Profile::reply(),
        "fulfil" => Profile::fulfil(),
        _ => return None,
    };
    let mut p = base;
    if deny {
        p = p.with_mode(Mode::Deny);
    }
    if let Some(r) = recipients {
        p = p.with_recipients(r);
    }
    Some(p)
}

fn print_violations(name: &str, vs: &[email_lint::Violation]) {
    for v in vs {
        eprintln!("{name}:{}: [{}] {}", v.line, v.rule, v.message);
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut kind = "cold";
    let mut deny = false;
    let mut recipients = None;
    let mut files: Vec<String> = Vec::new();
    let mut i = 0usize;
    while let Some(a) = args.get(i) {
        match a.as_str() {
            "--profile" => {
                let Some(v) = args.get(i + 1).map(String::as_str) else {
                    return usage();
                };
                kind = v;
                i += 1;
            }
            "--deny" => deny = true,
            "--recipients" => {
                let Some(v) = args.get(i + 1).map(String::as_str) else {
                    return usage();
                };
                match recipients_of(v) {
                    Some(r) => recipients = Some(r),
                    None => return usage(),
                }
                i += 1;
            }
            "-h" | "--help" => {
                return usage();
            }
            _ => files.push(a.clone()),
        }
        i += 1;
    }
    let Some(profile) = profile_of(kind, deny, recipients) else {
        return usage();
    };

    let use_stdin = files.is_empty() || files.iter().any(|f| f == "-");
    if files.iter().any(|f| f != "-") && use_stdin {
        // Mixing a path with "-" is a usage error: output attribution
        // would lie about which file a finding belongs to.
        return usage();
    }

    let mut bad = false;
    if use_stdin {
        let mut text = String::new();
        if std::io::stdin().read_to_string(&mut text).is_err() {
            eprintln!("email-lint: stdin is not valid UTF-8");
            return ExitCode::from(2);
        }
        let vs = lint(&text, &profile);
        bad |= !vs.is_empty();
        print_violations("stdin", &vs);
    } else {
        for f in &files {
            let vs = match lint_file(Path::new(f), &profile) {
                Ok(vs) => vs,
                Err(e) => {
                    eprintln!("{f}: unreadable: {e}");
                    return ExitCode::from(2);
                }
            };
            bad |= !vs.is_empty();
            print_violations(f, &vs);
        }
    }
    if bad {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
