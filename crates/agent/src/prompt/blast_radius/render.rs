// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The blast-radius text, bounded whatever the change: at most
//! [`MAX_FUNCTIONS_SHOWN`] changed functions and [`MAX_CONTRACTS_SHOWN`]
//! contracts a file, then a count of the rest; names and paths cut to
//! [`MAX_NAME_SHOWN`] bytes; each file's section at most
//! [`MAX_FILE_BYTES`], and the whole attachment at most
//! [`MAX_BLAST_BYTES`], with a note of what was left out.

use std::collections::BTreeMap;

use super::super::cut;
use super::{ChangedFile, Radius, SHOWN};

/// The most bytes of the whole blast-radius attachment.
pub const MAX_BLAST_BYTES: usize = 24 * 1024;
/// The most bytes of one file's section.
const MAX_FILE_BYTES: usize = 12 * 1024;
const MAX_FUNCTIONS_SHOWN: usize = 40;
const MAX_CONTRACTS_SHOWN: usize = 20;
const MAX_NAME_SHOWN: usize = 120;
const MAX_RANGES_SHOWN: usize = 40;

/// C6's blast-radius classes by call-site count.
pub fn blast_class(calls: usize) -> &'static str {
    match calls {
        0 => "none found",
        1..=5 => "LOW",
        6..=20 => "MEDIUM",
        21..=50 => "HIGH",
        _ => "CRITICAL",
    }
}

/// A name or path as shown: cut, with `...` when it was.
fn short(s: &str) -> String {
    if s.len() <= MAX_NAME_SHOWN { s.to_owned() } else { format!("{}...", cut(s, MAX_NAME_SHOWN)) }
}

fn more(total: usize, shown: usize) -> String {
    if total > shown { format!(" and {} more", total - shown) } else { String::new() }
}

fn ranges_text(ranges: &[(usize, usize)]) -> String {
    let parts: Vec<String> = ranges
        .iter()
        .take(MAX_RANGES_SHOWN)
        .map(|&(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") })
        .collect();
    format!("{}{}", parts.join(", "), more(ranges.len(), MAX_RANGES_SHOWN))
}

fn tests_text(tests: Option<&BTreeMap<String, usize>>) -> String {
    match tests {
        None => "no test file names it".to_owned(),
        Some(t) => {
            let shown: Vec<String> =
                t.iter().take(SHOWN).map(|(p, n)| format!("{} ({n} line(s))", short(p))).collect();
            format!("tests naming it: {}{}", shown.join(", "), more(t.len(), SHOWN))
        }
    }
}

/// Whether `line` fits in a file's section after `out`, with room kept
/// for the lines that say what was left out.
fn fits(out: &str, line: &str) -> bool {
    out.len() + line.len() + 1024 <= MAX_FILE_BYTES
}

/// `text` within `max` bytes, with a note when it was cut.
fn bounded(text: String, max: usize, what: &str) -> String {
    if text.len() <= max {
        return text;
    }
    let note = format!("\n[{what} cut at {max} bytes]\n");
    format!("{}{note}", cut(&text, max.saturating_sub(note.len())))
}

/// The blast-radius section for one changed file.
pub fn render_file(file: &ChangedFile, r: &Radius) -> String {
    let mut out = format!("#### `{}`\n\n", short(&file.path));
    match &file.ranges {
        Some(rs) if !rs.is_empty() => {
            out.push_str(&format!("Changed lines: {}.\n", ranges_text(rs)))
        }
        Some(_) => out.push_str("No line changed (a rename or a mode change).\n"),
        None => out.push_str(
            "No line information (a new or untracked file): every function counts as changed.\n",
        ),
    }
    let changed = file.changed_functions();
    if changed.is_empty() {
        out.push_str("No function body changed.\n");
    }
    let mut listed = 0;
    for f in changed.iter().take(MAX_FUNCTIONS_SHOWN) {
        let mut line = format!("- `{}` (L{}-L{}): ", short(&f.qualified()), f.start, f.end);
        if !f.callable() {
            line.push_str("not called by name; ");
        } else {
            let s = r.calls.get(&f.name).cloned().unwrap_or_default();
            line.push_str(&format!(
                "{} call site(s), blast radius {}",
                s.count,
                blast_class(s.count)
            ));
            if !s.shown.is_empty() {
                let shown: Vec<String> = s.shown.iter().map(|p| short(p)).collect();
                let more = if s.count > s.shown.len() { ", ..." } else { "" };
                line.push_str(&format!(" ({}{more})", shown.join(", ")));
            }
            line.push_str("; ");
        }
        line.push_str(&tests_text(r.tests.get(&f.name)));
        line.push_str(".\n");
        if !fits(&out, &line) {
            break;
        }
        out.push_str(&line);
        listed += 1;
    }
    if changed.len() > listed {
        out.push_str(&format!(
            "And {} more changed functions, not listed.\n",
            changed.len() - listed
        ));
    }
    let outside = file.outside();
    if !outside.is_empty() {
        out.push_str(&format!(
            "Changed outside any function body (declarations, state variables, events, imports): lines {}.\n",
            ranges_text(&outside)
        ));
    }
    let contracts = &file.outline.contracts;
    let mut listed = 0;
    for c in contracts.iter().take(MAX_CONTRACTS_SHOWN) {
        let line = format!("Contract `{}`: {}.\n", short(c), tests_text(r.tests.get(c)));
        if !fits(&out, &line) {
            break;
        }
        out.push_str(&line);
        listed += 1;
    }
    if contracts.len() > listed {
        out.push_str(&format!("And {} more contracts, not listed.\n", contracts.len() - listed));
    }
    bounded(out, MAX_FILE_BYTES, "this file's section")
}

/// The whole blast-radius attachment for a lens pass's files, at most
/// [`MAX_BLAST_BYTES`].
pub fn render(base: &str, files: &[&ChangedFile], r: &Radius) -> String {
    let mut out = format!(
        "The change set was taken against {base}. Call sites and tests are found by name across \
         the project's files, outside comments and strings; see the lens text for what that misses.\n"
    );
    let notes: String = r.notes.iter().map(|n| format!("\n{}\n", cut(n, 512))).collect();
    // Room kept for the notes and the line saying what was left out.
    let room = MAX_BLAST_BYTES.saturating_sub(notes.len() + 128);
    for (k, f) in files.iter().enumerate() {
        let section = render_file(f, r);
        if out.len() + 1 + section.len() > room {
            out.push_str(&format!(
                "\n{} more changed file(s) not shown: the blast radius stops at {MAX_BLAST_BYTES} bytes.\n",
                files.len() - k
            ));
            break;
        }
        out.push('\n');
        out.push_str(&section);
    }
    out.push_str(&notes);
    bounded(out, MAX_BLAST_BYTES, "blast radius")
}
