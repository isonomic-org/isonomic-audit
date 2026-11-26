// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Helpers shared by the matchers (port of R1's `matchers/utils.ts`, plus
//! the small idioms R1's hand-written matchers repeat).

use isonomic_audit_core::CandidateMatch;
use regex::Regex;

/// `content.split("\n")`.
pub fn lines(content: &str) -> Vec<&str> {
    content.split('\n').collect()
}

/// Line `i` (0-based) with two lines either side, joined by `\n`.
pub fn snippet(lines: &[&str], i: usize) -> String {
    let start = i.saturating_sub(2);
    let end = (i + 3).min(lines.len());
    lines[start..end].join("\n")
}

/// One candidate for line `i` (0-based), with the usual snippet.
pub fn hit(slug: &str, lines: &[&str], i: usize, label: &str) -> CandidateMatch {
    CandidateMatch::new(slug, &[line_no(i)], snippet(lines, i), label)
}

/// A candidate for line `i` whose snippet is
/// `lines.slice(max(0, i - before), min(len, i + after)).join("\n")`.
pub fn hit_win(
    slug: &str,
    lines: &[&str],
    i: usize,
    before: usize,
    after: usize,
    label: &str,
) -> CandidateMatch {
    let start = i.saturating_sub(before);
    let end = (i + after).min(lines.len());
    let snippet = if start < end { lines[start..end].join("\n") } else { String::new() };
    CandidateMatch::new(slug, &[line_no(i)], snippet, label)
}

/// A 0-based index as a 1-based line number.
pub fn line_no(i: usize) -> u32 {
    u32::try_from(i + 1).unwrap_or(u32::MAX)
}

/// Port of R1's `regexMatcher`: for each pattern, test every line; emit
/// one candidate per pattern that hit, with every hit line and the first
/// hit's snippet.
pub fn regex_matcher(
    slug: &str,
    patterns: &[(&Regex, &str)],
    content: &str,
) -> Vec<CandidateMatch> {
    collect(slug, patterns.iter().map(|(re, label)| (|l: &str| re.is_match(l), *label)), content)
}

/// A per-line test.
pub type LineTest<'a> = &'a dyn Fn(&str) -> bool;

/// [`regex_matcher`] with arbitrary line tests, for the patterns R1 writes
/// with look-around.
pub fn line_matcher(
    slug: &str,
    patterns: &[(LineTest<'_>, &str)],
    content: &str,
) -> Vec<CandidateMatch> {
    collect(slug, patterns.iter().map(|(t, label)| (|l: &str| t(l), *label)), content)
}

fn collect<'a, F: Fn(&str) -> bool>(
    slug: &str,
    patterns: impl Iterator<Item = (F, &'a str)>,
    content: &str,
) -> Vec<CandidateMatch> {
    let lines = lines(content);
    let mut out = Vec::new();
    for (test, label) in patterns {
        let mut hit_lines = Vec::new();
        let mut first = None;
        for (i, line) in lines.iter().enumerate() {
            if test(line) {
                hit_lines.push(line_no(i));
                if first.is_none() {
                    first = Some(snippet(&lines, i));
                }
            }
        }
        if let Some(snippet) = first {
            out.push(CandidateMatch::new(slug, &hit_lines, snippet, label));
        }
    }
    out
}

/// One candidate per hit line, pattern by pattern: the loop R1's
/// hand-written matchers repeat.
pub fn per_line(slug: &str, patterns: &[(&Regex, &str)], content: &str) -> Vec<CandidateMatch> {
    per_line_win(slug, patterns, content, 2, 3)
}

/// [`per_line`] with the snippet window of [`hit_win`].
pub fn per_line_win(
    slug: &str,
    patterns: &[(&Regex, &str)],
    content: &str,
    before: usize,
    after: usize,
) -> Vec<CandidateMatch> {
    let lines = lines(content);
    let mut out = Vec::new();
    for (re, label) in patterns {
        for (i, line) in lines.iter().enumerate() {
            if re.is_match(line) {
                out.push(hit_win(slug, &lines, i, before, after, label));
            }
        }
    }
    out
}

/// One candidate per line where some pattern hits, labelled by the first
/// pattern that does, with the snippet window of [`hit_win`].
pub fn first_per_line(
    slug: &str,
    patterns: &[(&Regex, &str)],
    content: &str,
    before: usize,
    after: usize,
) -> Vec<CandidateMatch> {
    let lines = lines(content);
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if let Some((_, label)) = patterns.iter().find(|(re, _)| re.is_match(line)) {
            out.push(hit_win(slug, &lines, i, before, after, label));
        }
    }
    out
}

/// One candidate for the whole file: every line where some pattern hits
/// (first pattern per line), the first hit's snippet, and up to `max`
/// distinct labels in first-seen order joined by ", ". The shape of R1's
/// wide-net matchers.
pub fn labeled_lines(
    slug: &str,
    patterns: &[(&Regex, &str)],
    content: &str,
    max: usize,
) -> Vec<CandidateMatch> {
    labeled_lines_win(slug, patterns, content, max, 2, 3)
}

/// [`labeled_lines`] with the snippet window of [`hit_win`].
pub fn labeled_lines_win(
    slug: &str,
    patterns: &[(&Regex, &str)],
    content: &str,
    max: usize,
    before: usize,
    after: usize,
) -> Vec<CandidateMatch> {
    let lines = lines(content);
    let mut hit_lines = Vec::new();
    let mut labels: Vec<&str> = Vec::new();
    let mut first = None;
    for (i, line) in lines.iter().enumerate() {
        if let Some((_, label)) = patterns.iter().find(|(re, _)| re.is_match(line)) {
            hit_lines.push(line_no(i));
            if !labels.contains(label) {
                labels.push(label);
            }
            first.get_or_insert_with(|| around(&lines, i, before, after));
        }
    }
    match first {
        Some(snippet) => {
            let label = labels.iter().take(max).copied().collect::<Vec<_>>().join(", ");
            vec![CandidateMatch::new(slug, &hit_lines, snippet, &label)]
        }
        None => Vec::new(),
    }
}

/// JavaScript's `lines.slice(start, end).join("\n")`, with JavaScript's
/// clamping of out-of-range bounds.
pub fn join_range(lines: &[&str], start: isize, end: isize) -> String {
    let len = lines.len() as isize;
    let clamp = |v: isize| if v < 0 { (len + v).max(0) } else { v.min(len) };
    let (s, e) = (clamp(start), clamp(end));
    if s >= e { String::new() } else { lines[s as usize..e as usize].join("\n") }
}

/// `lines.slice(start, min(len, end)).join("\n")` for non-negative bounds.
pub fn span(lines: &[&str], start: usize, end: usize) -> String {
    let end = end.min(lines.len());
    if start >= end { String::new() } else { lines[start..end].join("\n") }
}

/// Lines `i - before .. i + after` (clamped), joined by `\n`.
pub fn around(lines: &[&str], i: usize, before: usize, after: usize) -> String {
    span(lines, i.saturating_sub(before), i + after)
}

/// JavaScript's whitespace, for `trim()`.
pub fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

/// JavaScript's `String.prototype.trim`.
pub fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_space)
}

/// The number of `\n`-separated lines before byte offset `at`, plus one:
/// R1's `content.slice(0, index).split("\n").length`.
pub fn line_at(content: &str, at: usize) -> u32 {
    let n = content.as_bytes()[..at.min(content.len())].iter().filter(|&&b| b == b'\n').count();
    line_no(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regex_matcher_like_r1() {
        let re = Regex::new("x").unwrap();
        let out = regex_matcher("s", &[(&re, "l")], "a\nb\nx\nc\nd\ne\nx");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].snippet, "a\nb\nx\nc\nd");
        let lines: Vec<_> = out[0].line_numbers.iter().filter_map(|n| n.as_u64()).collect();
        assert_eq!(lines, [3, 7]);
        assert!(regex_matcher("s", &[(&re, "l")], "none").is_empty());
    }
}
