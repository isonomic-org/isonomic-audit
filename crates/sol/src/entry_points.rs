// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Solidity entry points (spec 5.10): a port of C5's entry-point script
//! onto C1's syntax tree, for the agent's
//! `sol_entry_points` tool. The Solidity lenses start from it.
//!
//! An entry point is a non-view, non-pure `external` or `public` function
//! with a body, declared in a contract, abstract contract or library, plus
//! `receive` and `fallback`. A function with no visibility counts as
//! public. Skipped, as in C5: interfaces, bodiless declarations, internal
//! and private functions, view and pure functions, free functions,
//! constructors, modifiers, and a function named exactly like its
//! contract.
//!
//! Each line is `path:line: [abstract|library] Container.header`, where the
//! header is the source from the name (or the `receive` / `fallback`
//! keyword) to the body's `{`, with comments dropped and whitespace
//! collapsed. An ordinary function merely named `receive` or `fallback`
//! carries C5's note that it is not the special function.
//!
//! Isonomic change: C5 reads headers with regular expressions; here C1
//! parses the file, and a file with any parse error, even one C1 recovers
//! from, is reported and skipped rather than listed in part. C1 parses
//! current Solidity only, so old files C5 reads come back skipped: the
//! unnamed `function () ...` fallback of 0.5 and earlier, and `constant`,
//! `var` and `throw` from before 0.5. Parsing runs in a process of its own when an
//! executable is given (as the lint runs do, `worker.rs`): a file built to
//! exhaust the parser's stack costs that call, not the audit.

use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use isonomic_audit_core::isolate;
use serde::{Deserialize, Serialize};
use solar::ast::{self, ContractKind, FunctionKind, ItemKind, StateMutability, Visibility};
use solar::interface::Session;
use solar::interface::source_map::FileName;
use solar::parse::Parser;

/// The argument that makes the executable serve one request.
pub const ARGUMENT: &str = "sol-entry-points";

/// The most source bytes one call parses.
pub const MAX_SOURCE_BYTES: usize = 64 * 1024 * 1024;

/// The exit status of a worker its watchdog ended for its memory.
const OVER_MEMORY: i32 = 4;

/// The exit status of a worker its watchdog ended for its parent being gone.
const ORPHANED: i32 = 5;

/// The longest one request may take in a process of its own.
pub const TIME_LIMIT: Duration = Duration::from_secs(30);

/// The most output one request may produce.
pub const MAX_OUTPUT_BYTES: u64 = 8 * 1024 * 1024;

/// Path parts C5 leaves out of a listing.
pub const EXCLUDED_PATH_PARTS: &[&str] = &["/interfaces/", "/mock/"];

/// Whether C5 leaves a project-relative path out of a listing.
pub fn excluded(rel: &str) -> bool {
    let slashed = format!("/{rel}");
    EXCLUDED_PATH_PARTS.iter().any(|p| slashed.contains(p))
}

/// One source to list: its project-relative path and its text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub path: String,
    pub text: String,
}

/// One entry point: its 1-based line and its listing text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Entry {
    pub line: usize,
    pub text: String,
}

/// One file's entry points, or why it was skipped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntries {
    pub path: String,
    pub entries: Vec<Entry>,
    pub error: Option<String>,
}

/// The entry points of one source, sorted by line. `Err` when C1 cannot
/// parse it.
pub fn entry_points(text: &str) -> Result<Vec<Entry>, String> {
    parsed(text, |sess, unit| {
        let newlines: Vec<usize> = text.match_indices('\n').map(|(i, _)| i).collect();
        let mut out = Vec::new();
        for item in unit.items.iter() {
            let ItemKind::Contract(c) = &item.kind else { continue };
            let tag = match c.kind {
                ContractKind::Interface => continue,
                ContractKind::AbstractContract => "[abstract] ",
                ContractKind::Library => "[library] ",
                ContractKind::Contract => "",
            };
            let container = c.name.as_str();
            for member in c.body.iter() {
                let ItemKind::Function(f) = &member.kind else { continue };
                if let Some(e) = entry(sess, text, &newlines, f, tag, container) {
                    out.push(e);
                }
            }
        }
        out.sort();
        out
    })
}

/// `f` of C1's syntax tree of `text`. `Err` for a source nested too deep
/// or with any parse error, even one C1 recovers from, since that still
/// leaves items out of the tree.
pub(crate) fn parsed<T>(
    text: &str,
    f: impl FnOnce(&Session, &ast::SourceUnit<'_>) -> T,
) -> Result<T, String> {
    if crate::run::too_deep(text.as_bytes()) {
        return Err("nesting too deep".to_owned());
    }
    let sess = Session::builder().with_silent_emitter(None).build();
    sess.enter_sequential(|| {
        let arena = ast::Arena::new();
        let mut parser =
            Parser::from_source_code(&sess, &arena, FileName::Custom("source".into()), text)
                .map_err(|_| "cannot be parsed".to_owned())?;
        let unit = parser.parse_file().map_err(|e| {
            e.emit();
            "cannot be parsed".to_owned()
        })?;
        if sess.dcx.has_errors().is_err() {
            return Err("cannot be parsed".to_owned());
        }
        Ok(f(&sess, &unit))
    })
}

fn entry(
    sess: &Session,
    text: &str,
    newlines: &[usize],
    f: &ast::ItemFunction<'_>,
    tag: &str,
    container: &str,
) -> Option<Entry> {
    let special = matches!(f.kind, FunctionKind::Receive | FunctionKind::Fallback);
    if !special && f.kind != FunctionKind::Function {
        return None;
    }
    f.body.as_ref()?;
    let visibility = f.header.visibility().unwrap_or(Visibility::Public);
    if !matches!(visibility, Visibility::External | Visibility::Public) {
        return None;
    }
    if matches!(f.header.state_mutability(), StateMutability::View | StateMutability::Pure) {
        return None;
    }
    let name = f.header.name.map(|n| n.as_str().to_owned());
    if !special && name.as_deref() == Some(container) {
        return None;
    }
    let sm = sess.source_map();
    let keyword = sm.span_to_range(f.header.span).ok()?.start;
    let from = match (special, f.header.name) {
        (false, Some(n)) => sm.span_to_range(n.span).ok()?.start,
        _ => keyword,
    };
    let to = sm.span_to_range(f.body_span).ok()?.start;
    let raw = text.get(from..to.max(from))?;
    let mut header = normalise(&drop_comments(raw));
    if !special && let Some(n @ ("receive" | "fallback")) = name.as_deref() {
        header.push_str(&format!(" // ordinary function named {n}, not the special {n} function"));
    }
    let line = newlines.partition_point(|&n| n < keyword) + 1;
    Some(Entry { line, text: format!("{tag}{container}.{header}") })
}

/// `s` with comments replaced by spaces; string literals are kept.
fn drop_comments(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match (b[i], b.get(i + 1)) {
            (b'/', Some(b'/')) => {
                while i < b.len() && b[i] != b'\n' {
                    out.push(b' ');
                    i += 1;
                }
            }
            (b'/', Some(b'*')) => {
                let end = s[i + 2..].find("*/").map_or(b.len(), |p| i + 2 + p + 2);
                out.extend(b[i..end].iter().map(|&c| if c == b'\n' { b'\n' } else { b' ' }));
                i = end;
            }
            (q @ (b'"' | b'\''), _) => {
                let mut j = i + 1;
                while j < b.len() && b[j] != q && b[j] != b'\n' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                let end = (j + 1).min(b.len());
                out.extend_from_slice(&b[i..end]);
                i = end;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    // Comments were replaced byte for byte, so the result is still UTF-8
    // everywhere except where a multibyte char sat in a comment.
    String::from_utf8_lossy(&out).into_owned()
}

/// C5's header clean-up: whitespace collapsed, none just inside
/// parentheses, none between the name and its parameter list.
fn normalise(s: &str) -> String {
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::with_capacity(collapsed.len());
    let mut chars = collapsed.chars().peekable();
    while let Some(c) = chars.next() {
        if c == ' ' && chars.peek() == Some(&')') {
            continue;
        }
        out.push(c);
        if c == '(' && chars.peek() == Some(&' ') {
            chars.next();
        }
    }
    if let Some(space) = out.find(' ')
        && out[space + 1..].starts_with('(')
        && !out[..space].contains('(')
    {
        out.remove(space);
    }
    out
}

/// Every source's entry points, in the order given.
pub fn list(sources: &[Source]) -> Vec<FileEntries> {
    sources
        .iter()
        .map(|s| match entry_points(&s.text) {
            Ok(entries) => FileEntries { path: s.path.clone(), entries, error: None },
            Err(e) => FileEntries { path: s.path.clone(), entries: vec![], error: Some(e) },
        })
        .collect()
}

/// C5's listing: one line per entry point, then its summary line, then a
/// line for each file that was skipped. `unread` counts the files the
/// caller could not read; they are skipped too.
pub fn render(files: &[FileEntries], unread: &[String]) -> String {
    let mut out = String::new();
    let (mut total, mut with) = (0, 0);
    for f in files {
        if !f.entries.is_empty() {
            with += 1;
        }
        for e in &f.entries {
            out.push_str(&format!("{}:{}: {}\n", f.path, e.line, e.text));
        }
        total += f.entries.len();
    }
    let skipped: Vec<String> = files
        .iter()
        .filter_map(|f| f.error.as_ref().map(|e| format!("{}: {e}", f.path)))
        .chain(unread.iter().cloned())
        .collect();
    out.push_str(&format!(
        "# {total} entry point(s) in {with} of {} .sol file(s)",
        files.len() + unread.len()
    ));
    if !skipped.is_empty() {
        out.push_str(&format!("; {} file(s) skipped", skipped.len()));
    }
    out.push('\n');
    for s in skipped {
        out.push_str(&format!("skipped {s}\n"));
    }
    out
}

/// Serves one request on standard input: the sources as JSON in, their
/// entry points as JSON out.
pub fn serve() -> i32 {
    serve_with(|sources: Vec<Source>| list(&sources))
}

/// Serves one request of a worker: `f` of the JSON on standard input, as
/// JSON on standard output, under the lint workers' memory limit.
pub(crate) fn serve_with<I: serde::de::DeserializeOwned, O: Serialize>(
    f: impl FnOnce(I) -> O,
) -> i32 {
    let limit = isolate::watch(isolate::Watch {
        orphaned: ORPHANED,
        time_limit: None,
        over_memory: OVER_MEMORY,
    });
    limit.store(crate::worker::MEMORY_LIMIT_BYTES, std::sync::atomic::Ordering::Relaxed);
    if isolate::over_memory(crate::worker::MEMORY_LIMIT_BYTES) {
        return OVER_MEMORY;
    }
    let mut text = String::new();
    let Some(input) = std::io::stdin()
        .read_to_string(&mut text)
        .ok()
        .and_then(|_| serde_json::from_str::<I>(&text).ok())
    else {
        return 2;
    };
    let Ok(json) = serde_json::to_vec(&f(input)) else { return 2 };
    let mut out = std::io::stdout().lock();
    if out.write_all(&json).and_then(|()| out.flush()).is_err() {
        return 2;
    }
    0
}

/// The sources' entry points, parsed in a process of `executable` when one
/// is given and in this process otherwise.
pub fn request(executable: Option<&Path>, sources: &[Source]) -> Result<Vec<FileEntries>, String> {
    request_with(executable, ARGUMENT, sources, list)
}

/// One worker request: `local` of the sources in this process without an
/// executable, else the answer of a process of `executable` started with
/// `argument`, within [`TIME_LIMIT`] and [`MAX_OUTPUT_BYTES`].
pub(crate) fn request_with<O: serde::de::DeserializeOwned>(
    executable: Option<&Path>,
    argument: &str,
    sources: &[Source],
    local: impl FnOnce(&[Source]) -> O,
) -> Result<O, String> {
    let bytes: usize = sources.iter().map(|s| s.text.len()).sum();
    if bytes > MAX_SOURCE_BYTES {
        return Err(format!(
            "the files are {bytes} bytes; one call parses at most {MAX_SOURCE_BYTES}; narrow the path"
        ));
    }
    let Some(exe) = executable else { return Ok(local(sources)) };
    let body = serde_json::to_vec(sources).map_err(|e| e.to_string())?;
    let outcome = isolate::run(exe, argument, body, TIME_LIMIT, MAX_OUTPUT_BYTES)
        .ok_or("the parser could not be started")?;
    match outcome.status {
        Some(0) => {}
        Some(OVER_MEMORY) => return Err("the parser went over its memory limit".to_owned()),
        _ => return Err("the parser stopped before it finished".to_owned()),
    }
    serde_json::from_slice(&outcome.output).map_err(|_| "the parser's output is unreadable".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalise_table() {
        assert_eq!(normalise("receive ()  external\n payable"), "receive() external payable");
        assert_eq!(normalise("f(\n  uint a,\n  uint b\n ) external"), "f(uint a, uint b) external");
        assert_eq!(normalise("f(uint a) external m (1)"), "f(uint a) external m (1)");
    }

    #[test]
    fn comments_go_strings_stay() {
        assert_eq!(drop_comments("a /* x\ny */ b // c"), "a     \n     b     ");
        assert_eq!(drop_comments("m(\"// not\")"), "m(\"// not\")");
    }

    #[test]
    fn excluded_paths() {
        assert!(excluded("src/interfaces/IFoo.sol"));
        assert!(excluded("test/mock/M.sol"));
        assert!(!excluded("src/mocks/M.sol"), "C5 matches /mock/ exactly");
        assert!(!excluded("src/Sale.sol"));
    }
}
