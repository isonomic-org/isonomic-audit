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
