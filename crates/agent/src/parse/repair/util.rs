// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
// Port of R1-D1's string utilities (THIRD_PARTY_NOTICES.md), ISC licence.

//! Character classes over UTF-16 code units, as R1-D1 tests them. `None`
//! stands for JavaScript's `undefined` (an index past the end).

pub(super) type U = Option<u16>;

pub(super) const fn c(ch: char) -> u16 {
    ch as u16
}

fn is(u: U, set: &str) -> bool {
    u.is_some_and(|u| set.encode_utf16().any(|s| s == u))
}

pub(super) fn is_hex(u: U) -> bool {
    u.is_some_and(|u| matches!(u, 0x30..=0x39 | 0x41..=0x46 | 0x61..=0x66))
}

pub(super) fn is_digit(u: U) -> bool {
    u.is_some_and(|u| (0x30..=0x39).contains(&u))
}

pub(super) fn is_valid_string_character(u: u16) -> bool {
    u >= 0x20
}

/// `isDelimiter(text[i])`: past the end is `undefined`, not a delimiter.
pub(super) fn is_delimiter(u: U) -> bool {
    is(u, ",:[]/{}()\n+")
}

/// `isDelimiter(text.charAt(i))`: past the end `charAt` gives `""`, and
/// `includes("")` is true, so it counts as a delimiter.
pub(super) fn is_delimiter_char_at(u: U) -> bool {
    u.is_none() || is_delimiter(u)
}

pub(super) fn is_function_name_char_start(u: U) -> bool {
    u.is_some_and(|u| matches!(u, 0x61..=0x7a | 0x41..=0x5a) || u == c('_') || u == c('$'))
}

pub(super) fn is_function_name_char(u: U) -> bool {
    is_function_name_char_start(u) || is_digit(u)
}

/// `regexUrlStart` against a whole slice.
pub(super) fn is_url_start(s: &[u16]) -> bool {
    let s = String::from_utf16_lossy(s);
    ["http", "https", "ftp", "mailto", "file", "data", "irc"]
        .iter()
        .any(|scheme| s.strip_prefix(scheme) == Some("://"))
}

/// `regexUrlChar`.
pub(super) fn is_url_char(u: U) -> bool {
    u.is_some_and(|u| {
        matches!(u, 0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a)
            || "-._~:/?#@!$&'()*+;=".encode_utf16().any(|s| s == u)
    })
}

pub(super) fn is_unquoted_string_delimiter(u: U) -> bool {
    is(u, ",[]/{}\n+")
}

pub(super) fn is_start_of_value(u: U) -> bool {
    is_quote(u)
        || u.is_some_and(|u| {
            matches!(u, 0x30..=0x39 | 0x41..=0x5a | 0x61..=0x7a)
                || u == c('_')
                || u == c('[')
                || u == c('{')
                || u == c('-')
        })
}

pub(super) fn is_control_character(u: u16) -> bool {
    matches!(u, 0x0a | 0x0d | 0x09 | 0x08 | 0x0c)
}

pub(super) fn is_whitespace(u: U) -> bool {
    matches!(u, Some(0x20 | 0x0a | 0x09 | 0x0d))
}

pub(super) fn is_whitespace_except_newline(u: U) -> bool {
    matches!(u, Some(0x20 | 0x09 | 0x0d))
}

pub(super) fn is_special_whitespace(u: U) -> bool {
    matches!(u, Some(0x00a0 | 0x180e | 0x2000..=0x200b | 0x202f | 0x205f | 0x3000 | 0xfeff))
}

pub(super) fn is_quote(u: U) -> bool {
    is_double_quote_like(u) || is_single_quote_like(u)
}

pub(super) fn is_double_quote_like(u: U) -> bool {
    matches!(u, Some(0x22 | 0x201c | 0x201d))
}

pub(super) fn is_double_quote(u: U) -> bool {
    u == Some(0x22)
}

pub(super) fn is_single_quote_like(u: U) -> bool {
    matches!(u, Some(0x27 | 0x2018 | 0x2019 | 0x60 | 0xb4))
}

pub(super) fn is_single_quote(u: U) -> bool {
    u == Some(0x27)
}

fn last_index_of(text: &[u16], needle: u16) -> Option<usize> {
    text.iter().rposition(|&u| u == needle)
}

/// `stripLastOccurrence` for a one-unit `needle`.
pub(super) fn strip_last_occurrence(text: &mut Vec<u16>, needle: u16, strip_remaining: bool) {
    if let Some(i) = last_index_of(text, needle) {
        if strip_remaining {
            text.truncate(i);
        } else {
            text.remove(i);
        }
    }
}

pub(super) fn insert_before_last_whitespace(text: &mut Vec<u16>, insert: &str) {
    let mut i = text.len();
    while i > 0 && is_whitespace(Some(text[i - 1])) {
        i -= 1;
    }
    let ins: Vec<u16> = insert.encode_utf16().collect();
    text.splice(i..i, ins);
}

/// `endsWithCommaOrNewline`: `/[,\n][ \t\r]*$/`.
pub(super) fn ends_with_comma_or_newline(text: &[u16]) -> bool {
    let mut i = text.len();
    while i > 0 && is_whitespace_except_newline(Some(text[i - 1])) {
        i -= 1;
    }
    i > 0 && matches!(text[i - 1], 0x2c | 0x0a)
}

/// `JSON.stringify` of a string, over code units (lone surrogates are
/// escaped, as well-formed stringify does).
pub(super) fn js_stringify(s: &[u16], out: &mut Vec<u16>) {
    out.push(c('"'));
    let mut k = 0;
    while k < s.len() {
        let u = s[k];
        let esc = |out: &mut Vec<u16>, t: &str| out.extend(t.encode_utf16());
        match u {
            0x22 => esc(out, "\\\""),
            0x5c => esc(out, "\\\\"),
            0x08 => esc(out, "\\b"),
            0x0c => esc(out, "\\f"),
            0x0a => esc(out, "\\n"),
            0x0d => esc(out, "\\r"),
            0x09 => esc(out, "\\t"),
            0..=0x1f => esc(out, &format!("\\u{u:04x}")),
            0xd800..=0xdbff if s.get(k + 1).is_some_and(|n| (0xdc00..=0xdfff).contains(n)) => {
                out.push(u);
                out.push(s[k + 1]);
                k += 1;
            }
            0xd800..=0xdfff => esc(out, &format!("\\u{u:04x}")),
            _ => out.push(u),
        }
        k += 1;
    }
    out.push(c('"'));
}
