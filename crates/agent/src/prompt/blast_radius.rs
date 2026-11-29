// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The change's blast radius for the differential-review lens (spec 5.10,
//! from C6's differential review): which functions of a changed Solidity
//! file the diff touches, the call sites of each across the project, and
//! the test files that name them or the file's contracts.
//!
//! Everything here reads text; the pipeline reads the diff and the files.
//! It is static and by name, as C6 counts callers (a search for
//! `name(`), so it misses calls through an interface or base contract
//! under another name, calls by selector, low-level calls and callers
//! outside the repository, and counts same-named functions of different
//! contracts together. Functions are found by a lexical scan, not a parse:
//! comments and strings are blanked, then `function`, `modifier`,
//! `constructor`, `receive` and `fallback` with a body are matched to
//! their closing brace. One pass over each text, so the work is linear
//! whatever the input.

use std::collections::{BTreeMap, HashMap};

use regex::Regex;

use super::lens_facts::code_only;

/// The most changed-function and contract names searched for in one run.
pub const MAX_NAMES: usize = 256;
/// The most call sites and test files listed for one function.
const SHOWN: usize = 10;
/// The most matches taken from one file.
const MAX_MATCHES_PER_FILE: usize = 4096;

/// One function, modifier, constructor, `receive` or `fallback` with a
/// body; lines are 1-based and inclusive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolFunction {
    /// The enclosing contract, library or interface; empty for a free function.
    pub contract: String,
    pub name: String,
    pub start: usize,
    pub end: usize,
}

impl SolFunction {
    pub fn qualified(&self) -> String {
        if self.contract.is_empty() {
            self.name.clone()
        } else {
            format!("{}.{}", self.contract, self.name)
        }
    }

    /// Whether others can call it by name: not a constructor, `receive`
    /// or `fallback`.
    pub fn callable(&self) -> bool {
        !matches!(self.name.as_str(), "constructor" | "receive" | "fallback")
    }
}

/// The contracts and functions of one source, in file order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outline {
    pub contracts: Vec<String>,
    pub functions: Vec<SolFunction>,
}

fn ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// The next identifier at or after `i` (whitespace skipped), and the
/// index after it, or `None` when something else comes first.
fn next_ident(code: &[u8], mut i: usize) -> Option<(String, usize)> {
    while i < code.len() && code[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    if i >= code.len() || !ident_start(code[i]) {
        return None;
    }
    while i < code.len() && ident_byte(code[i]) {
        i += 1;
    }
    Some((String::from_utf8_lossy(&code[start..i]).into_owned(), i))
}

fn next_byte(code: &[u8], mut i: usize) -> Option<u8> {
    while i < code.len() && code[i].is_ascii_whitespace() {
        i += 1;
    }
    code.get(i).copied()
}

/// The outline of a Solidity source, by one lexical pass.
pub fn outline(text: &str) -> Outline {
    let code = code_only(text);
    let code = code.as_bytes();
    let mut out = Outline::default();
    let (mut line, mut braces, mut parens) = (1usize, 0usize, 0usize);
    let mut pending: Option<(String, usize)> = None;
    let mut pending_contract: Option<String> = None;
    // (index into out.functions, brace depth at its `{`)
    let mut open: Option<(usize, usize)> = None;
    let mut contracts: Vec<(String, usize)> = Vec::new();
    let mut i = 0;
    while i < code.len() {
        let b = code[i];
        if ident_start(b) && (i == 0 || !ident_byte(code[i - 1])) {
            let mut j = i;
            while j < code.len() && ident_byte(code[j]) {
                j += 1;
            }
            let word = &code[i..j];
            let after_dot =
                i > 0 && code[..i].iter().rev().find(|c| !c.is_ascii_whitespace()) == Some(&b'.');
            if open.is_none() && pending.is_none() && !after_dot {
                match word {
                    b"contract" | b"library" | b"interface" => {
                        if let Some((name, _)) = next_ident(code, j) {
                            pending_contract = Some(name);
                        }
                    }
                    b"function" | b"modifier" => match next_ident(code, j) {
                        Some((name, _)) => pending = Some((name, line)),
                        // `function () external` is the old unnamed fallback.
                        None if word == b"function"
                            && next_byte(code, j) == Some(b'(')
                            && parens == 0 =>
                        {
                            pending = Some(("fallback".to_owned(), line))
                        }
                        None => {}
                    },
                    b"constructor" | b"receive" | b"fallback"
                        if next_byte(code, j) == Some(b'(') =>
                    {
                        pending = Some((String::from_utf8_lossy(word).into_owned(), line));
                    }
                    _ => {}
                }
            }
            i = j;
            continue;
        }
        match b {
            b'\n' => line += 1,
            b'(' => parens += 1,
            b')' => parens = parens.saturating_sub(1),
            b';' if parens == 0 => pending = None,
            b'{' => {
                if parens == 0 && open.is_none() {
                    if let Some((name, start)) = pending.take() {
                        let contract = contracts.last().map(|c| c.0.clone()).unwrap_or_default();
                        out.functions.push(SolFunction { contract, name, start, end: start });
                        open = Some((out.functions.len() - 1, braces));
                    } else if let Some(name) = pending_contract.take() {
                        out.contracts.push(name.clone());
                        contracts.push((name, braces));
                    }
                }
                braces += 1;
            }
            b'}' => {
                braces = braces.saturating_sub(1);
                if let Some((f, depth)) = open
                    && depth == braces
                {
                    out.functions[f].end = line;
                    open = None;
                } else if contracts.last().is_some_and(|c| c.1 == braces) {
                    contracts.pop();
                }
            }
            _ => {}
        }
        i += 1;
    }
    if let Some((f, _)) = open {
        out.functions[f].end = line;
    }
    out
}

/// The changed line ranges of each file in `git diff -U0` output, in the
/// new version's numbering. A deletion marks the lines either side of it.
/// Paths git quotes (unusual characters) are not read, so such a file has
/// no line information.
pub fn changed_lines(diff: &str) -> BTreeMap<String, Vec<(usize, usize)>> {
    let mut out: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    let mut current: Option<String> = None;
    // A `+++` line names the file only in a header; in a hunk it is an
    // added line that starts with `++`.
    let mut header = false;
    for l in diff.lines() {
        if l.starts_with("diff --git ") {
            header = true;
            current = None;
        } else if let Some(h) = l.strip_prefix("@@ ") {
            header = false;
            let Some(p) = &current else { continue };
            let Some(new) = h.split(' ').find_map(|w| w.strip_prefix('+')) else { continue };
            let mut it = new.splitn(2, ',');
            let start: usize = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let count: usize = it.next().map_or(Some(1), |s| s.parse().ok()).unwrap_or(1);
            let end = start.saturating_add(count.max(1)).saturating_sub(1);
            let range = if count == 0 {
                (start.max(1), start.saturating_add(1))
            } else {
                (start.max(1), end)
            };
            out.entry(p.clone()).or_default().push(range);
        } else if let (true, Some(path)) = (header, l.strip_prefix("+++ ")) {
            current = path.strip_prefix("b/").map(str::to_owned);
            if let Some(p) = &current {
                out.entry(p.clone()).or_default();
            }
        }
    }
    out
}

/// Whether a path is a test: under `test/` or `tests/`, or named
/// `*.t.sol`, `*.test.*` or `*.spec.*`.
pub fn is_test_path(path: &str) -> bool {
    let p = format!("/{path}");
    let name = path.rsplit('/').next().unwrap_or(path);
    p.contains("/test/")
        || p.contains("/tests/")
        || name.ends_with(".t.sol")
        || name.contains(".test.")
        || name.contains(".spec.")
}

/// A file of the change set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangedFile {
    pub path: String,
    /// `None`: no line information (a new or untracked file, or git gave
    /// none), so every function counts as changed.
    pub ranges: Option<Vec<(usize, usize)>>,
    pub outline: Outline,
}

impl ChangedFile {
    /// The functions any changed line falls in.
    pub fn changed_functions(&self) -> Vec<&SolFunction> {
        let fs = &self.outline.functions;
        let Some(ranges) = &self.ranges else { return fs.iter().collect() };
        let mut hit = vec![false; fs.len()];
        for &(a, b) in ranges {
            // Functions do not nest and are in order: the first that ends
            // at or after `a`, then on while they start by `b`.
            let mut k = fs.partition_point(|f| f.end < a);
            while k < fs.len() && fs[k].start <= b {
                hit[k] = true;
                k += 1;
            }
        }
        fs.iter().zip(hit).filter(|(_, h)| *h).map(|(f, _)| f).collect()
    }

    /// The changed ranges outside every function.
    pub fn outside(&self) -> Vec<(usize, usize)> {
        let fs = &self.outline.functions;
        let Some(ranges) = &self.ranges else { return Vec::new() };
        ranges
            .iter()
            .copied()
            .filter(|&(a, b)| {
                let k = fs.partition_point(|f| f.end < a);
                !(k < fs.len() && fs[k].start <= b)
            })
            .collect()
    }
}

/// Where names are called and mentioned.
pub struct NameIndex {
    names: Vec<String>,
    call: Regex,
    word: Regex,
}

fn line_of(newlines: &[usize], at: usize) -> usize {
    newlines.partition_point(|&n| n < at) + 1
}

impl NameIndex {
    /// An index of up to [`MAX_NAMES`] identifiers; `None` when there are none.
    pub fn new(names: impl IntoIterator<Item = String>) -> Option<NameIndex> {
        let mut names: Vec<String> = names
            .into_iter()
            // `\b` takes `$` for a boundary, so such names are left out.
            .filter(|n| {
                n.bytes().next().is_some_and(ident_start)
                    && n.bytes().all(|b| ident_byte(b) && b != b'$')
            })
            .collect();
        names.sort();
        names.dedup();
        names.truncate(MAX_NAMES);
        if names.is_empty() {
            return None;
        }
        let alt: Vec<String> = names.iter().map(|n| regex::escape(n)).collect();
        let alt = alt.join("|");
        let call = Regex::new(&format!(r"\b({alt})\s*\(")).ok()?;
        let word = Regex::new(&format!(r"\b({alt})\b")).ok()?;
        Some(NameIndex { names, call, word })
    }

    pub fn names(&self) -> &[String] {
        &self.names
    }

    fn scan(&self, re: &Regex, text: &str, skip_decl: bool) -> Vec<(String, usize)> {
        let code = code_only(text);
        let newlines: Vec<usize> = code.match_indices('\n').map(|(i, _)| i).collect();
        let decl = |at: usize| {
            let before = code[..at].trim_end();
            ["function", "modifier", "event", "error"].iter().any(|k| {
                before.ends_with(k)
                    && !before[..before.len() - k.len()].bytes().next_back().is_some_and(ident_byte)
            })
        };
        re.captures_iter(&code)
            .take(MAX_MATCHES_PER_FILE)
            .filter_map(|c| c.get(1))
            .filter(|m| !(skip_decl && decl(m.start())))
            .map(|m| (m.as_str().to_owned(), line_of(&newlines, m.start())))
            .collect()
    }

    /// Call sites in one source, declarations aside: (name, line).
    pub fn calls(&self, text: &str) -> Vec<(String, usize)> {
        self.scan(&self.call, text, true)
    }

    /// Every mention in one source, outside comments and strings.
    pub fn mentions(&self, text: &str) -> Vec<(String, usize)> {
        self.scan(&self.word, text, false)
    }
}

/// Call sites of one name: how many, and the first few as `path:line`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sightings {
    pub count: usize,
    pub shown: Vec<String>,
}

impl Sightings {
    pub fn add(&mut self, path: &str, line: usize) {
        self.count += 1;
        if self.shown.len() < SHOWN {
            self.shown.push(format!("{path}:{line}"));
        }
    }
}

/// What the project search found, for every changed file of the run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Radius {
    /// Call sites outside test files, by name.
    pub calls: HashMap<String, Sightings>,
    /// Test files mentioning each name, with how many lines.
    pub tests: HashMap<String, BTreeMap<String, usize>>,
    /// Said once, after the files: how the search was bounded.
    pub notes: Vec<String>,
}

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

fn ranges_text(ranges: &[(usize, usize)]) -> String {
    let parts: Vec<String> = ranges
        .iter()
        .take(40)
        .map(|&(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") })
        .collect();
    let more =
        if ranges.len() > 40 { format!(" and {} more", ranges.len() - 40) } else { String::new() };
    format!("{}{more}", parts.join(", "))
}

fn tests_text(tests: Option<&BTreeMap<String, usize>>) -> String {
    match tests {
        None => "no test file names it".to_owned(),
        Some(t) => {
            let shown: Vec<String> =
                t.iter().take(SHOWN).map(|(p, n)| format!("{p} ({n} line(s))")).collect();
            let more = if t.len() > SHOWN {
                format!(" and {} more", t.len() - SHOWN)
            } else {
                String::new()
            };
            format!("tests naming it: {}{more}", shown.join(", "))
        }
    }
}

/// The blast-radius section for one changed file.
pub fn render_file(file: &ChangedFile, r: &Radius) -> String {
    let mut out = format!("#### `{}`\n\n", file.path);
    match &file.ranges {
        Some(rs) if !rs.is_empty() => {
            out.push_str(&format!("Changed lines: {}.\n", ranges_text(rs)))
        }
        _ => out.push_str(
            "No line information (a new or untracked file): every function counts as changed.\n",
        ),
    }
    let changed = file.changed_functions();
    if changed.is_empty() {
        out.push_str("No function body changed.\n");
    }
    for f in changed {
        out.push_str(&format!("- `{}` (L{}-L{}): ", f.qualified(), f.start, f.end));
        if !f.callable() {
            out.push_str("not called by name; ");
        } else {
            let s = r.calls.get(&f.name).cloned().unwrap_or_default();
            out.push_str(&format!(
                "{} call site(s), blast radius {}",
                s.count,
                blast_class(s.count)
            ));
            if !s.shown.is_empty() {
                let more = if s.count > s.shown.len() { ", ..." } else { "" };
                out.push_str(&format!(" ({}{more})", s.shown.join(", ")));
            }
            out.push_str("; ");
        }
        out.push_str(&tests_text(r.tests.get(&f.name)));
        out.push_str(".\n");
    }
    let outside = file.outside();
    if !outside.is_empty() {
        out.push_str(&format!(
            "Changed outside any function body (declarations, state variables, events, imports): lines {}.\n",
            ranges_text(&outside)
        ));
    }
    for c in &file.outline.contracts {
        out.push_str(&format!("Contract `{c}`: {}.\n", tests_text(r.tests.get(c))));
    }
    out
}

/// The whole blast-radius attachment for a lens pass's files.
pub fn render(base: &str, files: &[&ChangedFile], r: &Radius) -> String {
    let mut out = format!(
        "The change set was taken against {base}. Call sites and tests are found by name across \
         the project's files, outside comments and strings; see the lens text for what that misses.\n"
    );
    for f in files {
        out.push('\n');
        out.push_str(&render_file(f, r));
    }
    for n in &r.notes {
        out.push_str(&format!("\n{n}\n"));
    }
    out
}

#[cfg(test)]
mod tests;
