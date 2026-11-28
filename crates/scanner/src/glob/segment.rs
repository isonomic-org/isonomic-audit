// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Per-segment compilation: a glob segment to a regex.

use super::{GlobError, Guard, Part};
use regex::Regex;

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

pub(super) fn compile_segment(seg: &str, dot: bool, whole: &str) -> Result<Part, GlobError> {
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
