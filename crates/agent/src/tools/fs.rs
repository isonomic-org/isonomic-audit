// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! File tools: `read_file`, `search`, `find_files`, `list_dir`.

use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::Path;

use isonomic_audit_scanner::glob::Glob;
use isonomic_audit_scanner::walk::{IgnoreSet, walk_files};
use regex::RegexBuilder;
use serde::Deserialize;

use super::ToolBox;
use super::cap::clip;

/// Directories the file tools never list or search. Unlike the scanner's
/// ignore list, tests, fixtures and docs stay visible: they are evidence.
pub const AGENT_IGNORE: &[&str] = &[
    "**/.git/**",
    "**/.isonomic-audit/data/**",
    "**/node_modules/**",
    "**/target/**",
    "**/dist/**",
    "**/build/**",
    "**/.next/**",
    "**/.turbo/**",
    "**/coverage/**",
];

/// Longest pattern or glob the tools accept.
const MAX_PATTERN: usize = 1000;
/// Longest line echoed by `search`.
const MAX_LINE: usize = 300;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReadFile {
    path: String,
    start: Option<u64>,
    end: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Search {
    pattern: String,
    glob: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FindFiles {
    glob: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ListDir {
    #[serde(default)]
    path: String,
}

pub(super) fn read_file(tb: &ToolBox, a: ReadFile) -> Result<String, String> {
    let (rel, abs) = tb.resolve(&a.path)?;
    let text = read_text(tb, &rel, &abs)?;
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len() as u64;
    let start = a.start.unwrap_or(1);
    let span = tb.caps.read_lines.max(1) as u64 - 1;
    let end = a.end.unwrap_or(start.saturating_add(span));
    if start == 0 || end < start {
        return Err(format!("invalid range: start {start}, end {end}"));
    }
    if total == 0 {
        return Ok(format!("{rel} (empty file)"));
    }
    if start > total {
        return Err(format!("start {start} is past the end of {rel} ({total} lines)"));
    }
    let end = end.min(total);
    let mut out = format!("{rel} (lines {start}-{end} of {total})\n");
    for (i, l) in lines.iter().enumerate().take(end as usize).skip(start as usize - 1) {
        let _ = writeln!(out, "{:>6}\t{l}", i + 1);
        if out.len() > tb.caps.max_bytes {
            break;
        }
    }
    Ok(out)
}

pub(super) fn search(tb: &ToolBox, a: Search) -> Result<String, String> {
    if a.pattern.is_empty() || a.pattern.len() > MAX_PATTERN {
        return Err(format!("pattern must be 1 to {MAX_PATTERN} bytes"));
    }
    let re = RegexBuilder::new(&a.pattern)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map_err(|e| format!("invalid pattern: {}", clip(&e.to_string(), 300)))?;
    let glob = a.glob.as_deref().map(compile_glob).transpose()?;
    let mut out = String::new();
    let mut shown = 0usize;
    let mut more = false;
    'files: for rel in files(tb) {
        if glob.as_ref().is_some_and(|g| !g.is_match(&rel)) {
            continue;
        }
        let Ok((_, abs)) = tb.resolve(&rel) else { continue };
        let Ok(text) = read_text(tb, &rel, &abs) else { continue };
        for (i, line) in text.lines().enumerate() {
            if !re.is_match(line) {
                continue;
            }
            if shown == tb.caps.search_matches || out.len() > tb.caps.max_bytes {
                more = true;
                break 'files;
            }
            let _ = writeln!(out, "{rel}:{}: {}", i + 1, clip(line, MAX_LINE));
            shown += 1;
        }
    }
    if shown == 0 {
        return Ok("no matches".to_owned());
    }
    if more {
        let _ = writeln!(out, "[{shown} matches shown; more not listed, narrow the search]");
    }
    Ok(out)
}

pub(super) fn find_files(tb: &ToolBox, a: FindFiles) -> Result<String, String> {
    let glob = compile_glob(&a.glob)?;
    let hits: Vec<String> = files(tb).into_iter().filter(|f| glob.is_match(f)).collect();
    Ok(listing(hits, tb.caps.list_entries, "no files match"))
}

pub(super) fn list_dir(tb: &ToolBox, a: ListDir) -> Result<String, String> {
    let (rel, abs) = tb.resolve(&a.path)?;
    let entries = fs::read_dir(&abs).map_err(|_| format!("not a directory: {}", show(&rel)))?;
    let mut names = Vec::new();
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let child = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
        if super::is_git_internal(&child) {
            continue;
        }
        let Ok(ft) = e.file_type() else { continue };
        let suffix = if ft.is_symlink() {
            "@"
        } else if ft.is_dir() {
            "/"
        } else {
            ""
        };
        names.push(format!("{name}{suffix}"));
    }
    names.sort();
    Ok(listing(names, tb.caps.list_entries, "empty directory"))
}

/// Every file the tools may see, sorted.
pub(super) fn files(tb: &ToolBox) -> Vec<String> {
    let ignore = IgnoreSet::new(AGENT_IGNORE).expect("static ignore list compiles");
    walk_files(tb.root(), &ignore)
}

fn compile_glob(g: &str) -> Result<Glob, String> {
    if g.is_empty() || g.len() > MAX_PATTERN {
        return Err(format!("glob must be 1 to {MAX_PATTERN} bytes"));
    }
    let g = g.trim_start_matches("./");
    if g.starts_with('/') || g.split('/').any(|s| s == "..") {
        return Err("glob must be relative to the project root".to_owned());
    }
    Glob::new(g, true).map_err(|e| format!("invalid glob: {}", clip(&e.to_string(), 300)))
}

fn listing(items: Vec<String>, max: usize, empty: &str) -> String {
    if items.is_empty() {
        return empty.to_owned();
    }
    let total = items.len();
    let mut out = items.into_iter().take(max).collect::<Vec<_>>().join("\n");
    out.push('\n');
    if total > max {
        let _ = writeln!(out, "[{max} of {total} shown]");
    }
    out
}

/// A jailed regular file as text, refusing large and binary files.
pub(super) fn read_text(tb: &ToolBox, rel: &str, abs: &Path) -> Result<String, String> {
    let meta = fs::metadata(abs).map_err(|_| format!("no such file: {}", show(rel)))?;
    if !meta.is_file() {
        return Err(format!("not a file: {}", show(rel)));
    }
    if meta.len() > tb.caps.max_file_bytes {
        return Err(format!("file too large to read: {rel} ({} bytes)", meta.len()));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    fs::File::open(abs)
        .and_then(|f| f.take(tb.caps.max_file_bytes).read_to_end(&mut bytes))
        .map_err(|_| format!("cannot read: {rel}"))?;
    if bytes.iter().take(8192).any(|&b| b == 0) {
        return Err(format!("binary file: {rel}"));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(super) fn show(rel: &str) -> &str {
    if rel.is_empty() { "." } else { rel }
}
