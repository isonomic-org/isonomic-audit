// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Brace expansion (port of brace-expansion 5).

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
