// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Glob matching with the semantics of R1's file walker.
//!
//! R1 globs with a JavaScript glob library whose matching rules differ from
//! the usual Rust crates in ways that decide which files a matcher sees:
//!
//! - `*` and `**` never match a name starting with `.` unless the pattern
//!   segment itself starts with a literal `.` (`dot: false`, used for
//!   matcher file patterns). Ignore patterns are matched with `dot: true`.
//! - `{a,b}` and `{1..3}` expand before matching; `{a}` stays literal.
//! - `[...]` is a character class, so `[...slug]` matches one character.
//! - `*(a|b)`, `+(..)`, `?(..)` and `@(..)` are pattern groups.
//! - `dir/**` matches everything under `dir`, and `dir/` itself.
//!
//! This module ports that behaviour: brace expansion, per-segment
//! compilation and the globstar matcher. Negated groups `!(..)` need
//! look-ahead and are refused; no built-in pattern uses them.

mod brace;
mod segment;

pub use brace::brace_expand;
use regex::Regex;
use segment::compile_segment;

/// Why a pattern was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GlobError {
    #[error("negated pattern groups are not supported: {0}")]
    Negated(String),
    #[error("invalid glob {pattern}: {reason}")]
    Invalid { pattern: String, reason: String },
}

/// One compiled path segment.
#[derive(Debug, Clone)]
enum Part {
    Globstar,
    Literal(String),
    Pattern { re: Regex, guard: Guard },
}

/// The start-of-segment restriction R1 adds in front of magic segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Guard {
    None,
    /// The name must not start with `.`.
    NoDot,
    /// The name must not be `.` or `..`.
    NoTraversal,
}

impl Part {
    fn test(&self, name: &str) -> bool {
        match self {
            Part::Globstar => false,
            Part::Literal(s) => s == name,
            Part::Pattern { re, guard } => {
                let guarded = match guard {
                    Guard::None => true,
                    Guard::NoDot => !name.starts_with('.'),
                    Guard::NoTraversal => name != "." && name != "..",
                };
                guarded && re.is_match(name)
            }
        }
    }
}

/// A compiled glob: the brace-expanded alternatives, each split into
/// segments.
#[derive(Debug, Clone)]
pub struct Glob {
    pattern: String,
    dot: bool,
    set: Vec<Vec<Part>>,
}

impl Glob {
    /// Compiles `pattern`. `dot` is R1's `dot` option.
    pub fn new(pattern: &str, dot: bool) -> Result<Glob, GlobError> {
        let mut set = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for alt in brace_expand(pattern) {
            if !seen.insert(alt.clone()) {
                continue;
            }
            let mut parts = Vec::new();
            for seg in slash_split(&alt) {
                parts.push(compile_segment(&seg, dot, pattern)?);
            }
            set.push(collapse_globstars(parts));
        }
        Ok(Glob { pattern: pattern.to_owned(), dot, set })
    }

    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Whether a relative, `/`-separated path matches.
    pub fn is_match(&self, path: &str) -> bool {
        if self.set.is_empty() {
            return false;
        }
        let file = slash_split(path);
        self.set.iter().any(|pat| self.match_one(&file, pat))
    }

    /// Whether the pattern's last segment is `**` in every alternative:
    /// R1 prunes a directory's children when such a pattern matches
    /// `dir/`.
    pub fn ends_with_globstar(&self) -> bool {
        self.set.iter().all(|p| matches!(p.last(), Some(Part::Globstar)))
    }

    fn match_one(&self, file: &[String], pattern: &[Part]) -> bool {
        if pattern.iter().any(|p| matches!(p, Part::Globstar)) {
            self.match_globstar(file, pattern)
        } else {
            match_plain(file, 0, pattern) == Some(true)
        }
    }

    fn is_swallowable(&self, f: &str) -> bool {
        !(f == "." || f == ".." || (!self.dot && f.starts_with('.')))
    }

    fn match_globstar(&self, file: &[String], pattern: &[Part]) -> bool {
        let first = pattern.iter().position(|p| matches!(p, Part::Globstar)).unwrap_or(0);
        let last = pattern.iter().rposition(|p| matches!(p, Part::Globstar)).unwrap_or(0);
        let head = &pattern[..first];
        let body = if first < last { &pattern[first + 1..last] } else { &[][..] };
        let tail = &pattern[last + 1..];
        let mut file_index = 0;
        if !head.is_empty() {
            if file.len() < head.len() || match_plain(&file[..head.len()], 0, head) != Some(true) {
                return false;
            }
            file_index = head.len();
        }
        let mut tail_match = 0;
        if !tail.is_empty() {
            if tail.len() + file_index > file.len() {
                return false;
            }
            let tail_start = file.len() - tail.len();
            if match_plain_at(file, tail_start, tail) {
                tail_match = tail.len();
            } else {
                if file.last().map(String::as_str) != Some("")
                    || file_index + tail.len() == file.len()
                {
                    return false;
                }
                if !match_plain_at(file, tail_start - 1, tail) {
                    return false;
                }
                tail_match = tail.len() + 1;
            }
        }
        if body.is_empty() {
            let mut saw_some = tail_match > 0;
            for f in &file[file_index..file.len() - tail_match] {
                saw_some = true;
                if !self.is_swallowable(f) {
                    return false;
                }
            }
            return saw_some;
        }
        // Body sections between globstars, each with the last file index
        // it may start at.
        let mut sections: Vec<(Vec<&Part>, usize)> = vec![(Vec::new(), 0)];
        let mut non_gs = 0usize;
        let mut sums = vec![0usize];
        for b in body {
            if matches!(b, Part::Globstar) {
                sums.push(non_gs);
                sections.push((Vec::new(), 0));
            } else {
                if let Some(s) = sections.last_mut() {
                    s.0.push(b);
                }
                non_gs += 1;
            }
        }
        let file_len = file.len() - tail_match;
        let n = sections.len();
        for (k, s) in sections.iter_mut().enumerate() {
            let sum = sums[n - 1 - k];
            s.1 = file_len.saturating_sub(sum + s.0.len());
            if file_len < sum + s.0.len() {
                // No room: mark impossible.
                s.1 = usize::MAX;
            }
        }
        self.match_sections(file, &sections, file_index, 0, 0, tail_match > 0) == Some(true)
    }

    fn match_sections(
        &self,
        file: &[String],
        sections: &[(Vec<&Part>, usize)],
        mut file_index: usize,
        idx: usize,
        depth: usize,
        mut saw_tail: bool,
    ) -> Option<bool> {
        let Some((body, after)) = sections.get(idx) else {
            for f in &file[file_index.min(file.len())..] {
                saw_tail = true;
                if !self.is_swallowable(f) {
                    return Some(false);
                }
            }
            return Some(saw_tail);
        };
        if *after == usize::MAX {
            return None;
        }
        while file_index <= *after {
            let end = (file_index + body.len()).min(file.len());
            let m = match_refs(&file[..end], file_index, body);
            if m && depth < 200 {
                let sub = self.match_sections(
                    file,
                    sections,
                    file_index + body.len(),
                    idx + 1,
                    depth + 1,
                    saw_tail,
                );
                // R1 stops at the first section result that is not a
                // plain failure, including "no room left".
                if sub != Some(false) {
                    return sub;
                }
            }
            match file.get(file_index) {
                Some(f) if self.is_swallowable(f) => file_index += 1,
                _ => return Some(false),
            }
        }
        None
    }
}

/// R1's `#matchOne` for a pattern without globstars, starting at `fi`.
/// `Some(true)` on a match.
fn match_plain(file: &[String], fi: usize, pattern: &[Part]) -> Option<bool> {
    let refs: Vec<&Part> = pattern.iter().collect();
    Some(match_refs(file, fi, &refs))
}

fn match_plain_at(file: &[String], fi: usize, pattern: &[Part]) -> bool {
    match_plain(file, fi, pattern) == Some(true)
}

fn match_refs(file: &[String], start: usize, pattern: &[&Part]) -> bool {
    let (mut fi, mut pi) = (start, 0);
    while fi < file.len() && pi < pattern.len() {
        if !pattern[pi].test(&file[fi]) {
            return false;
        }
        fi += 1;
        pi += 1;
    }
    if fi == file.len() && pi == pattern.len() {
        true
    } else if fi == file.len() {
        false
    } else {
        fi == file.len() - 1 && file[fi].is_empty()
    }
}

/// Splits on runs of `/`, as R1 does on POSIX.
fn slash_split(p: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_slash = false;
    for c in p.chars() {
        if c == '/' {
            if !prev_slash {
                out.push(std::mem::take(&mut cur));
            }
            prev_slash = true;
        } else {
            cur.push(c);
            prev_slash = false;
        }
    }
    out.push(cur);
    out
}

/// Adjacent `**` segments mean the same as one.
fn collapse_globstars(parts: Vec<Part>) -> Vec<Part> {
    let mut out: Vec<Part> = Vec::with_capacity(parts.len());
    for p in parts {
        if matches!(p, Part::Globstar) && matches!(out.last(), Some(Part::Globstar)) {
            continue;
        }
        out.push(p);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, path: &str, dot: bool) -> bool {
        Glob::new(p, dot).unwrap().is_match(path)
    }

    #[test]
    fn braces() {
        assert_eq!(brace_expand("**/*.{ts,tsx}"), ["**/*.ts", "**/*.tsx"]);
        assert_eq!(brace_expand("a{b}c"), ["a{b}c"]);
        assert_eq!(brace_expand("{1..3}"), ["1", "2", "3"]);
        assert_eq!(brace_expand("a{b,{c,d}}e"), ["abe", "ace", "ade"]);
        assert_eq!(brace_expand("x{a,b}{1,2}"), ["xa1", "xa2", "xb1", "xb2"]);
    }

    #[test]
    fn dot_rules() {
        assert!(m("**/*.ts", "a/b.ts", false));
        assert!(m("**/*.ts", "b.ts", false));
        assert!(!m("**/*.ts", ".a/b.ts", false));
        assert!(!m("**/*.ts", "a/.b.ts", false));
        assert!(m("**/*.ts", ".a/b.ts", true));
        assert!(m(".github/workflows/*.yml", ".github/workflows/ci.yml", false));
        assert!(m("**/.env*", "a/.env.local", false));
    }

    #[test]
    fn globstar_tails() {
        assert!(m("**/node_modules/**", "node_modules/x.js", true));
        assert!(m("**/node_modules/**", "a/node_modules/b/x.js", true));
        assert!(!m("**/test/**", "src/test", true));
        assert!(m("**/test/**", "src/test/", true));
        assert!(m("a/**", "a/", true));
        assert!(!m("a/**", "a", true));
    }

    #[test]
    fn classes_and_groups() {
        assert!(m("**/[...slug]/**/*.ts", "a/s/b.ts", false));
        assert!(!m("**/[...slug]/**/*.ts", "a/[...slug]/b.ts", false));
        assert!(m("**/[[...rest]]/route.ts", "x/r]/route.ts", false));
        assert!(m("**/app/**(protected)**/route.ts", "app/anything/route.ts", false));
        assert!(m("**/(payload)/**/*.ts", "a/(payload)/b.ts", false));
        assert!(m("**/+page.server.ts", "src/+page.server.ts", false));
        assert!(m("@(a|b).js", "b.js", false));
        assert!(Glob::new("!(a).js", false).is_err());
    }
}
