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

use regex::Regex;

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

// --- Segment compilation ---

#[derive(Debug)]
enum Node {
    Text(String),
    Ext { kind: char, alts: Vec<Vec<Node>> },
}

fn is_ext_type(c: char) -> bool {
    matches!(c, '!' | '?' | '+' | '*' | '@')
}

/// Splits a segment into text runs and pattern groups, skipping over
/// classes and escapes the way R1's parser does.
fn parse_nodes(chars: &[char], mut i: usize, in_ext: bool) -> (Vec<Vec<Node>>, usize, bool) {
    let mut alts: Vec<Vec<Node>> = Vec::new();
    let mut cur: Vec<Node> = Vec::new();
    let mut acc = String::new();
    let mut escaping = false;
    let mut in_brace = false;
    let mut brace_start = 0usize;
    let mut brace_neg = false;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        if escaping || c == '\\' {
            escaping = !escaping;
            acc.push(c);
            continue;
        }
        if in_brace {
            if i == brace_start + 1 {
                if c == '^' || c == '!' {
                    brace_neg = true;
                }
            } else if c == ']' && !(i == brace_start + 2 && brace_neg) {
                in_brace = false;
            }
            acc.push(c);
            continue;
        } else if c == '[' {
            in_brace = true;
            brace_start = i;
            brace_neg = false;
            acc.push(c);
            continue;
        }
        if is_ext_type(c) && chars.get(i) == Some(&'(') {
            let start = i - 1;
            let (sub, end, closed) = parse_nodes(chars, i + 1, true);
            if closed {
                if !acc.is_empty() {
                    cur.push(Node::Text(std::mem::take(&mut acc)));
                }
                cur.push(Node::Ext { kind: c, alts: sub });
                i = end;
                continue;
            }
            // Unclosed: the rest is literal text from the type character.
            acc.extend(&chars[start..]);
            i = chars.len();
            continue;
        }
        if in_ext && c == '|' {
            if !acc.is_empty() {
                cur.push(Node::Text(std::mem::take(&mut acc)));
            }
            alts.push(std::mem::take(&mut cur));
            continue;
        }
        if in_ext && c == ')' {
            if !acc.is_empty() {
                cur.push(Node::Text(std::mem::take(&mut acc)));
            }
            alts.push(cur);
            return (alts, i, true);
        }
        acc.push(c);
    }
    if !acc.is_empty() {
        cur.push(Node::Text(acc));
    }
    alts.push(cur);
    (alts, i, !in_ext)
}

/// What the compiled source starts with, for the start guard.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lead {
    Magic,
    Dot,
    DotDot,
    Other,
}

fn compile_segment(seg: &str, dot: bool, whole: &str) -> Result<Part, GlobError> {
    if seg == "**" {
        return Ok(Part::Globstar);
    }
    if seg.is_empty() {
        return Ok(Part::Literal(String::new()));
    }
    let chars: Vec<char> = seg.chars().collect();
    let (alts, _, _) = parse_nodes(&chars, 0, false);
    let nodes = alts.into_iter().next().unwrap_or_default();
    let only_text = nodes.iter().all(|n| matches!(n, Node::Text(_)));
    let mut src = String::new();
    let mut magic = false;
    let mut lead = None;
    for (k, n) in nodes.iter().enumerate() {
        match n {
            Node::Text(t) => {
                let no_empty = only_text && nodes.len() == 1;
                let (s, m, l) = glob_text(t, no_empty);
                if k == 0 {
                    lead = Some(l);
                }
                magic |= m;
                src.push_str(&s);
            }
            Node::Ext { kind, alts } => {
                if *kind == '!' {
                    return Err(GlobError::Negated(whole.to_owned()));
                }
                magic = true;
                let mut bodies = Vec::new();
                for alt in alts {
                    let mut b = String::new();
                    for n in alt {
                        b.push_str(&ext_node_source(n, whole)?);
                    }
                    bodies.push(b);
                }
                let body = bodies.join("|");
                let close = match kind {
                    '@' => ")",
                    '?' => ")?",
                    '+' => ")+",
                    _ => ")*",
                };
                src.push_str("(?:");
                src.push_str(&body);
                src.push_str(close);
            }
        }
    }
    if !magic {
        return Ok(Part::Literal(unescape(seg)));
    }
    let justdots = nodes.len() == 1 && (seg == "." || seg == "..");
    let guard = match lead {
        Some(_) if justdots => Guard::None,
        Some(Lead::Magic) => {
            if dot {
                Guard::NoTraversal
            } else {
                Guard::NoDot
            }
        }
        Some(Lead::Dot) | Some(Lead::DotDot) if dot => Guard::NoTraversal,
        // R1's fast path for `.*`: any dot name but `.` and `..`.
        Some(Lead::Dot) if is_dot_star(seg) => Guard::NoTraversal,
        _ => Guard::None,
    };
    let re = Regex::new(&format!("^(?:{src})$"))
        .map_err(|e| GlobError::Invalid { pattern: whole.to_owned(), reason: e.to_string() })?;
    Ok(Part::Pattern { re, guard })
}

fn is_dot_star(seg: &str) -> bool {
    seg.len() > 1 && seg.starts_with('.') && seg[1..].bytes().all(|b| b == b'*')
}

fn ext_node_source(n: &Node, whole: &str) -> Result<String, GlobError> {
    match n {
        Node::Text(t) => Ok(glob_text(t, false).0),
        Node::Ext { kind, alts } => {
            if *kind == '!' {
                return Err(GlobError::Negated(whole.to_owned()));
            }
            let mut bodies = Vec::new();
            for alt in alts {
                let mut b = String::new();
                for n in alt {
                    b.push_str(&ext_node_source(n, whole)?);
                }
                bodies.push(b);
            }
            let close = match kind {
                '@' => ")",
                '?' => ")?",
                '+' => ")+",
                _ => ")*",
            };
            Ok(format!("(?:{}{close}", bodies.join("|")))
        }
    }
}

const STAR: &str = "[^/]*?";
const STAR_NO_EMPTY: &str = "[^/]+?";
const QMARK: &str = "[^/]";

/// A text run to regex source: stars, question marks, classes, escapes.
/// Returns the source, whether it has magic, and how it starts.
fn glob_text(glob: &str, no_empty: bool) -> (String, bool, Lead) {
    let chars: Vec<char> = glob.chars().collect();
    let mut re = String::new();
    let mut magic = false;
    let mut escaping = false;
    let mut in_star = false;
    let mut lead_tokens: Vec<Lead> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if escaping {
            escaping = false;
            re.push_str(&regex::escape(&c.to_string()));
            lead_tokens.push(if c == '.' { Lead::Dot } else { Lead::Other });
            i += 1;
            continue;
        }
        if c == '*' {
            if !in_star {
                in_star = true;
                let all_stars = chars.iter().all(|&x| x == '*');
                re.push_str(if no_empty && all_stars { STAR_NO_EMPTY } else { STAR });
                magic = true;
                lead_tokens.push(Lead::Magic);
            }
            i += 1;
            continue;
        }
        in_star = false;
        if c == '\\' {
            if i == chars.len() - 1 {
                re.push_str("\\\\");
                lead_tokens.push(Lead::Other);
            } else {
                escaping = true;
            }
            i += 1;
            continue;
        }
        if c == '['
            && let Some((src, consumed, single)) = parse_class(&chars, i)
        {
            re.push_str(&src);
            magic = true;
            lead_tokens.push(match single {
                Some('.') => Lead::Dot,
                Some(_) => Lead::Other,
                None => Lead::Magic,
            });
            i += consumed;
            continue;
        }
        if c == '?' {
            re.push_str(QMARK);
            magic = true;
            lead_tokens.push(Lead::Magic);
            i += 1;
            continue;
        }
        re.push_str(&regex::escape(&c.to_string()));
        lead_tokens.push(if c == '.' { Lead::Dot } else { Lead::Other });
        i += 1;
    }
    let lead = match lead_tokens.as_slice() {
        [Lead::Magic, ..] => Lead::Magic,
        [Lead::Dot, Lead::Magic, ..] => Lead::Dot,
        [Lead::Dot, Lead::Dot, Lead::Magic, ..] => Lead::DotDot,
        _ => Lead::Other,
    };
    (re, magic, lead)
}

const POSIX_CLASSES: &[(&str, &str, bool)] = &[
    ("[:alnum:]", r"\p{L}\p{Nl}\p{Nd}", false),
    ("[:alpha:]", r"\p{L}\p{Nl}", false),
    ("[:ascii:]", r"\x00-\x7f", false),
    ("[:blank:]", r"\p{Zs}\t", false),
    ("[:cntrl:]", r"\p{Cc}", false),
    ("[:digit:]", r"\p{Nd}", false),
    ("[:graph:]", r"\p{Z}\p{C}", true),
    ("[:lower:]", r"\p{Ll}", false),
    ("[:print:]", r"\p{C}", false),
    ("[:punct:]", r"\p{P}", false),
    ("[:space:]", r"\p{Z}\t\r\n\x0B\x0C", false),
    ("[:upper:]", r"\p{Lu}", false),
    ("[:word:]", r"\p{L}\p{Nl}\p{Nd}\p{Pc}", false),
    ("[:xdigit:]", r"A-Fa-f0-9", false),
];

/// A character to class-member source, escaped for Rust's class syntax.
fn class_char(c: char) -> String {
    if c.is_ascii_alphanumeric() { c.to_string() } else { format!("\\x{{{:X}}}", c as u32) }
}

/// A `[...]` class at `pos`. Returns the source, the characters consumed,
/// and the character when the class is a single literal one. `None` when
/// the class is not closed and `[` is literal.
fn parse_class(chars: &[char], pos: usize) -> Option<(String, usize, Option<char>)> {
    let mut ranges: Vec<String> = Vec::new();
    let mut negs: Vec<String> = Vec::new();
    let mut single: Vec<char> = Vec::new();
    let mut i = pos + 1;
    let mut saw_start = false;
    let mut escaping = false;
    let mut negate = false;
    let mut end_pos = pos;
    let mut range_start: Option<char> = None;
    'outer: while i < chars.len() {
        let c = chars[i];
        if (c == '!' || c == '^') && i == pos + 1 {
            negate = true;
            i += 1;
            continue;
        }
        if c == ']' && saw_start && !escaping {
            end_pos = i + 1;
            break;
        }
        saw_start = true;
        if c == '\\' && !escaping {
            escaping = true;
            i += 1;
            continue;
        }
        if c == '[' && !escaping {
            for (name, src, neg) in POSIX_CLASSES {
                let n: Vec<char> = name.chars().collect();
                if chars[i..].starts_with(&n) {
                    if range_start.is_some() {
                        return Some((NEVER.to_owned(), chars.len() - pos, None));
                    }
                    i += n.len();
                    if *neg {
                        negs.push((*src).to_owned());
                    } else {
                        ranges.push((*src).to_owned());
                    }
                    single.clear();
                    single.push('\u{0}');
                    single.push('\u{0}');
                    continue 'outer;
                }
            }
        }
        escaping = false;
        if let Some(rs) = range_start.take() {
            if c > rs {
                ranges.push(format!("{}-{}", class_char(rs), class_char(c)));
                single.push('\u{0}');
                single.push('\u{0}');
            } else if c == rs {
                ranges.push(class_char(c));
                single.push(c);
            }
            i += 1;
            continue;
        }
        if chars.get(i + 1) == Some(&'-') && chars.get(i + 2) == Some(&']') {
            ranges.push(class_char(c));
            ranges.push(class_char('-'));
            single.push('\u{0}');
            single.push('\u{0}');
            i += 2;
            continue;
        }
        if chars.get(i + 1) == Some(&'-') {
            range_start = Some(c);
            i += 2;
            continue;
        }
        ranges.push(class_char(c));
        single.push(c);
        i += 1;
    }
    if end_pos < i || end_pos == pos {
        return None;
    }
    if ranges.is_empty() && negs.is_empty() {
        return Some((NEVER.to_owned(), chars.len() - pos, None));
    }
    if negs.is_empty() && ranges.len() == 1 && single.len() == 1 && !negate {
        let c = single[0];
        return Some((regex::escape(&c.to_string()), end_pos - pos, Some(c)));
    }
    let sranges = format!("[{}{}]", if negate { "^" } else { "" }, ranges.concat());
    let snegs = format!("[{}{}]", if negate { "" } else { "^" }, negs.concat());
    let comb = if !ranges.is_empty() && !negs.is_empty() {
        format!("(?:{sranges}|{snegs})")
    } else if !ranges.is_empty() {
        sranges
    } else {
        snegs
    };
    Some((comb, end_pos - pos, None))
}

/// Matches nothing.
const NEVER: &str = r"[^\x00-\x{10FFFF}]";

/// Removes glob escapes from a segment with no magic.
fn unescape(s: &str) -> String {
    // `[x]` around a single plain character means the character.
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

// --- Brace expansion (port of brace-expansion 5) ---

const ESC_SLASH: char = '\u{E000}';
const ESC_OPEN: char = '\u{E001}';
const ESC_CLOSE: char = '\u{E002}';
const ESC_COMMA: char = '\u{E003}';
const ESC_PERIOD: char = '\u{E004}';
const EXPANSION_MAX: usize = 100_000;

/// Expands braces the way R1's matcher does before matching.
pub fn brace_expand(pattern: &str) -> Vec<String> {
    if !has_brace_pair(pattern) {
        return vec![pattern.to_owned()];
    }
    if pattern.is_empty() {
        return Vec::new();
    }
    let mut s = pattern.to_owned();
    if s.starts_with("{}") {
        s = format!("\\{{\\}}{}", &s[2..]);
    }
    expand_inner(&escape_braces(&s), true).into_iter().map(|e| unescape_braces(&e)).collect()
}

/// R1's shortcut: a `{` followed by a `}` with no `{` between.
fn has_brace_pair(p: &str) -> bool {
    let mut open = false;
    for c in p.chars() {
        match c {
            '{' => open = true,
            '}' if open => return true,
            _ => {}
        }
    }
    false
}

fn escape_braces(s: &str) -> String {
    s.replace("\\\\", &ESC_SLASH.to_string())
        .replace("\\{", &ESC_OPEN.to_string())
        .replace("\\}", &ESC_CLOSE.to_string())
        .replace("\\,", &ESC_COMMA.to_string())
        .replace("\\.", &ESC_PERIOD.to_string())
}

fn unescape_braces(s: &str) -> String {
    s.replace(ESC_SLASH, "\\")
        .replace(ESC_OPEN, "{")
        .replace(ESC_CLOSE, "}")
        .replace(ESC_COMMA, ",")
        .replace(ESC_PERIOD, ".")
}

struct Balanced {
    pre: String,
    body: String,
    post: String,
}

/// Port of balanced-match for `{` and `}` (single characters).
fn balanced(s: &str) -> Option<Balanced> {
    let chars: Vec<char> = s.chars().collect();
    let find =
        |c: char, from: usize| chars.iter().skip(from).position(|&x| x == c).map(|p| p + from);
    let mut ai = find('{', 0)?;
    let mut bi = find('}', ai + 1)?;
    let mut i = ai as isize;
    let mut begs: Vec<usize> = Vec::new();
    let mut left = chars.len();
    let mut right = 0usize;
    let mut result: Option<(usize, usize)> = None;
    let mut ai_opt = Some(ai);
    let mut bi_opt = Some(bi);
    while i >= 0 && result.is_none() {
        let iu = i as usize;
        if Some(iu) == ai_opt {
            begs.push(iu);
            ai_opt = find('{', iu + 1);
        } else if begs.len() == 1 {
            result = Some((begs.pop()?, bi_opt?));
        } else {
            let beg = begs.pop()?;
            if beg < left {
                left = beg;
                right = bi_opt?;
            }
            bi_opt = find('}', iu + 1);
        }
        i = match (ai_opt, bi_opt) {
            (Some(a), Some(b)) if a < b => a as isize,
            (Some(a), None) => a as isize,
            (_, Some(b)) => b as isize,
            (None, None) => -1,
        };
        if let Some(a) = ai_opt {
            ai = a;
        }
        if let Some(b) = bi_opt {
            bi = b;
        }
    }
    let _ = (ai, bi);
    if result.is_none() && !begs.is_empty() && right > 0 {
        result = Some((left, right));
    }
    let (a, b) = result?;
    Some(Balanced {
        pre: chars[..a].iter().collect(),
        body: chars[a + 1..b].iter().collect(),
        post: chars[b + 1..].iter().collect(),
    })
}

fn parse_comma_parts(s: &str) -> Vec<String> {
    if s.is_empty() {
        return vec![String::new()];
    }
    let Some(m) = balanced(s) else {
        return s.split(',').map(str::to_owned).collect();
    };
    let mut p: Vec<String> = m.pre.split(',').map(str::to_owned).collect();
    if let Some(last) = p.last_mut() {
        last.push('{');
        last.push_str(&m.body);
        last.push('}');
    }
    let mut post_parts = parse_comma_parts(&m.post);
    if !m.post.is_empty() {
        let first = post_parts.remove(0);
        if let Some(last) = p.last_mut() {
            last.push_str(&first);
        }
        p.extend(post_parts);
    }
    p
}

fn is_numeric_seq(body: &str) -> bool {
    let parts: Vec<&str> = body.split("..").collect();
    let num = |s: &str| {
        let s = s.strip_prefix('-').unwrap_or(s);
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    };
    (parts.len() == 2 || parts.len() == 3) && parts.iter().all(|p| num(p))
}

fn is_alpha_seq(body: &str) -> bool {
    let parts: Vec<&str> = body.split("..").collect();
    let alpha = |s: &str| s.len() == 1 && s.bytes().all(|b| b.is_ascii_alphabetic());
    let num = |s: &str| {
        let s = s.strip_prefix('-').unwrap_or(s);
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    };
    match parts.as_slice() {
        [a, b] => alpha(a) && alpha(b),
        [a, b, c] => alpha(a) && alpha(b) && num(c),
        _ => false,
    }
}

fn numeric(s: &str) -> i64 {
    s.parse::<i64>().unwrap_or_else(|_| s.chars().next().map_or(0, |c| c as i64))
}

/// Whether `post` has a `,` (not doubled) followed later by `}`.
fn post_has_comma_then_close(post: &str) -> bool {
    let chars: Vec<char> = post.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c == ',' && chars.get(i + 1) != Some(&',') && chars[i + 1..].contains(&'}') {
            return true;
        }
    }
    false
}

fn expand_inner(s: &str, mut is_top: bool) -> Vec<String> {
    let mut s = s.to_owned();
    loop {
        let Some(m) = balanced(&s) else {
            return vec![s];
        };
        if m.pre.ends_with('$') {
            let post =
                if m.post.is_empty() { vec![String::new()] } else { expand_inner(&m.post, false) };
            return post.iter().map(|p| format!("{}{{{}}}{}", m.pre, m.body, p)).collect();
        }
        let numeric_seq = is_numeric_seq(&m.body);
        let alpha_seq = is_alpha_seq(&m.body);
        let is_seq = numeric_seq || alpha_seq;
        let is_options = m.body.contains(',');
        if !is_seq && !is_options {
            if post_has_comma_then_close(&m.post) {
                s = format!("{}{{{}{}{}", m.pre, m.body, ESC_CLOSE, m.post);
                is_top = true;
                continue;
            }
            return vec![s];
        }
        let post =
            if m.post.is_empty() { vec![String::new()] } else { expand_inner(&m.post, false) };
        let n: Vec<String> = if is_seq {
            m.body.split("..").map(str::to_owned).collect()
        } else {
            let n = parse_comma_parts(&m.body);
            if n.len() == 1 {
                let inner: Vec<String> =
                    expand_inner(&n[0], false).into_iter().map(|x| format!("{{{x}}}")).collect();
                if inner.len() == 1 {
                    return post.iter().map(|p| format!("{}{}{}", m.pre, inner[0], p)).collect();
                }
                inner
            } else {
                n
            }
        };
        let mut items: Vec<String> = Vec::new();
        if is_seq {
            let x = numeric(&n[0]);
            let y = numeric(&n[1]);
            let width = n[0].len().max(n[1].len());
            let mut incr = if n.len() == 3 { numeric(&n[2]).abs().max(1) } else { 1 };
            let reverse = y < x;
            if reverse {
                incr = -incr;
            }
            let pad = n.iter().any(|e| {
                let e = e.strip_prefix('-').unwrap_or(e);
                e.len() > 1 && e.starts_with('0') && e.as_bytes()[1].is_ascii_digit()
            });
            let mut i = x;
            while (if reverse { i >= y } else { i <= y }) && items.len() < EXPANSION_MAX {
                let c = if alpha_seq {
                    let ch = char::from_u32(i as u32).unwrap_or('\0');
                    if ch == '\\' { String::new() } else { ch.to_string() }
                } else {
                    let mut c = i.to_string();
                    if pad && c.len() < width {
                        let z = "0".repeat(width - c.len());
                        c = if i < 0 { format!("-{z}{}", &c[1..]) } else { format!("{z}{c}") };
                    }
                    c
                };
                items.push(c);
                i += incr;
            }
        } else {
            for e in &n {
                items.extend(expand_inner(e, false));
            }
        }
        let mut out = Vec::new();
        for it in &items {
            for p in &post {
                if out.len() >= EXPANSION_MAX {
                    break;
                }
                let e = format!("{}{}{}", m.pre, it, p);
                if !is_top || is_seq || !e.is_empty() {
                    out.push(e);
                }
            }
        }
        return out;
    }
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
