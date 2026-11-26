// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! JavaScript regular expressions on Rust's engine (Isonomic change).
//!
//! R1's matchers are JavaScript regex literals. They are ported verbatim
//! and translated here, once, into Rust syntax with JavaScript's meaning:
//!
//! - `\d`, `\w` and `\b` are ASCII, as in JavaScript without the `u` flag.
//! - `\s` is JavaScript's set (Unicode spaces and line terminators).
//! - `.` excludes JavaScript's four line terminators unless `s` is set.
//! - `\uHHHH` (and surrogate pairs) become code points; unknown letter
//!   escapes such as `\e` are the letter itself; `{` that does not start a
//!   valid quantifier is literal.
//!
//! Look-around and backreferences have no Rust equivalent and are refused;
//! the three R1 matchers that use look-around are rewritten by hand.
//!
//! Known, accepted differences: with the `m` flag, `^` and `$` treat only
//! `\n` as a line break (records are read with `\r\n` normalised to `\n`),
//! and repetition counts code points where JavaScript counts UTF-16 units.

use std::fmt::Write as _;

use regex::Regex;

/// Why a JavaScript pattern was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JsRegexError {
    #[error("look-around is not supported: /{0}/")]
    LookAround(String),
    #[error("backreferences are not supported: /{0}/")]
    Backreference(String),
    #[error("unsupported flag {flag:?}: /{pattern}/")]
    Flag { pattern: String, flag: char },
    #[error("invalid regular expression /{pattern}/: {reason}")]
    Invalid { pattern: String, reason: String },
}

const JS_SPACE: &str = r"\t\n\x0B\x0C\r \x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}";
const JS_WORD: &str = "0-9A-Za-z_";
const JS_DIGIT: &str = "0-9";
const JS_DOT: &str = r"[^\n\r\x{2028}\x{2029}]";

/// Translates a JavaScript pattern and flags to Rust syntax.
pub fn translate(source: &str, flags: &str) -> Result<String, JsRegexError> {
    let mut prefix = String::new();
    let mut dot_all = false;
    for f in flags.chars() {
        match f {
            'i' => prefix.push('i'),
            'm' => prefix.push('m'),
            's' => dot_all = true,
            'g' | 'y' | 'd' => {}
            other => return Err(JsRegexError::Flag { pattern: source.to_owned(), flag: other }),
        }
    }
    let chars: Vec<char> = source.chars().collect();
    let mut t = Translator { src: source, chars: &chars, i: 0, out: String::new(), dot_all };
    t.run()?;
    Ok(if prefix.is_empty() { t.out } else { format!("(?{prefix}){}", t.out) })
}

/// Translates and compiles.
pub fn compile(source: &str, flags: &str) -> Result<Regex, JsRegexError> {
    let rust = translate(source, flags)?;
    regex::RegexBuilder::new(&rust)
        .size_limit(64 << 20)
        .build()
        .map_err(|e| JsRegexError::Invalid { pattern: source.to_owned(), reason: e.to_string() })
}

/// A compiled pattern from a static source; panics on a bad built-in
/// pattern (the examples test compiles every one).
pub fn must(source: &str, flags: &str) -> Regex {
    match compile(source, flags) {
        Ok(r) => r,
        Err(e) => panic!("built-in pattern: {e}"),
    }
}

/// A lazily compiled JavaScript regex literal:
/// `jre!(r"fetch\s*\(")` or `jre!(r"select", "i")`.
#[macro_export]
macro_rules! jre {
    ($src:expr) => {
        $crate::jre!($src, "")
    };
    ($src:expr, $flags:expr) => {{
        static RE: ::std::sync::OnceLock<::regex::Regex> = ::std::sync::OnceLock::new();
        RE.get_or_init(|| $crate::jsre::must($src, $flags))
    }};
}

/// A lazily compiled pattern built from a runtime string, for R1's
/// `new RegExp(String.raw\`...${X}...\`)` patterns.
#[macro_export]
macro_rules! jre_dyn {
    ($build:expr, $flags:expr) => {{
        static RE: ::std::sync::OnceLock<::regex::Regex> = ::std::sync::OnceLock::new();
        RE.get_or_init(|| $crate::jsre::must(&$build, $flags))
    }};
}

struct Translator<'a> {
    src: &'a str,
    chars: &'a [char],
    i: usize,
    out: String,
    dot_all: bool,
}

fn lit(c: char) -> String {
    if c.is_ascii_alphanumeric() || c == '_' || c == ' ' {
        c.to_string()
    } else {
        format!("\\x{{{:X}}}", c as u32)
    }
}

impl Translator<'_> {
    fn peek(&self, off: usize) -> Option<char> {
        self.chars.get(self.i + off).copied()
    }

    fn err_look(&self) -> JsRegexError {
        JsRegexError::LookAround(self.src.to_owned())
    }

    fn run(&mut self) -> Result<(), JsRegexError> {
        while self.i < self.chars.len() {
            let c = self.chars[self.i];
            match c {
                '\\' => {
                    self.i += 1;
                    self.escape_outside()?;
                }
                '[' => {
                    self.i += 1;
                    self.class()?;
                }
                '(' => {
                    self.i += 1;
                    if self.peek(0) == Some('?') {
                        match (self.peek(1), self.peek(2)) {
                            (Some(':'), _) => {
                                self.out.push_str("(?:");
                                self.i += 2;
                            }
                            (Some('='), _) | (Some('!'), _) => return Err(self.err_look()),
                            (Some('<'), Some('=')) | (Some('<'), Some('!')) => {
                                return Err(self.err_look());
                            }
                            (Some('<'), _) => {
                                self.out.push_str("(?P<");
                                self.i += 2;
                                while let Some(ch) = self.peek(0) {
                                    self.i += 1;
                                    self.out.push(ch);
                                    if ch == '>' {
                                        break;
                                    }
                                }
                            }
                            _ => {
                                return Err(JsRegexError::Invalid {
                                    pattern: self.src.to_owned(),
                                    reason: "unknown group".into(),
                                });
                            }
                        }
                    } else {
                        self.out.push('(');
                    }
                }
                '.' => {
                    self.out.push_str(if self.dot_all { "(?s:.)" } else { JS_DOT });
                    self.i += 1;
                }
                '{' => {
                    if let Some(q) = self.quantifier() {
                        self.out.push_str(&q);
                    } else {
                        self.out.push_str(r"\{");
                        self.i += 1;
                    }
                }
                '}' => {
                    self.out.push_str(r"\}");
                    self.i += 1;
                }
                ']' => {
                    self.out.push_str(r"\]");
                    self.i += 1;
                }
                '^' | '$' | '|' | ')' | '*' | '+' | '?' => {
                    self.out.push(c);
                    self.i += 1;
                }
                _ => {
                    self.out.push_str(&lit(c));
                    self.i += 1;
                }
            }
        }
        Ok(())
    }

    /// `{n}`, `{n,}` or `{n,m}` at the cursor, consumed and returned.
    fn quantifier(&mut self) -> Option<String> {
        let mut j = self.i + 1;
        let digits = |j: &mut usize| {
            let s = *j;
            while self.chars.get(*j).is_some_and(char::is_ascii_digit) {
                *j += 1;
            }
            *j > s
        };
        if !digits(&mut j) {
            return None;
        }
        if self.chars.get(j) == Some(&',') {
            j += 1;
            digits(&mut j);
        }
        if self.chars.get(j) != Some(&'}') {
            return None;
        }
        let q: String = self.chars[self.i..=j].iter().collect();
        self.i = j + 1;
        Some(q)
    }

    fn hex(&self, from: usize, n: usize) -> Option<u32> {
        let s: String = self.chars.get(from..from + n)?.iter().collect();
        if s.len() == n && s.chars().all(|c| c.is_ascii_hexdigit()) {
            u32::from_str_radix(&s, 16).ok()
        } else {
            None
        }
    }

    /// The character an escape stands for, when it stands for one, with
    /// the cursor just past the backslash. Advances past the escape.
    fn escape_char(&mut self, in_class: bool) -> Result<Option<char>, JsRegexError> {
        let Some(c) = self.peek(0) else {
            return Ok(Some('\\'));
        };
        let simple = match c {
            't' => Some('\t'),
            'n' => Some('\n'),
            'r' => Some('\r'),
            'v' => Some('\x0B'),
            'f' => Some('\x0C'),
            '0' if !self.peek(1).is_some_and(|d| d.is_ascii_digit()) => Some('\0'),
            'b' if in_class => Some('\x08'),
            _ => None,
        };
        if let Some(s) = simple {
            self.i += 1;
            return Ok(Some(s));
        }
        match c {
            'x' => {
                if let Some(v) = self.hex(self.i + 1, 2) {
                    self.i += 3;
                    return Ok(char::from_u32(v));
                }
                self.i += 1;
                Ok(Some('x'))
            }
            'u' => {
                if let Some(v) = self.hex(self.i + 1, 4) {
                    self.i += 5;
                    if (0xD800..0xDC00).contains(&v)
                        && self.peek(0) == Some('\\')
                        && self.peek(1) == Some('u')
                        && let Some(lo) = self.hex(self.i + 2, 4)
                        && (0xDC00..0xE000).contains(&lo)
                    {
                        self.i += 6;
                        return Ok(char::from_u32(0x10000 + ((v - 0xD800) << 10) + (lo - 0xDC00)));
                    }
                    return match char::from_u32(v) {
                        Some(ch) => Ok(Some(ch)),
                        None => Err(JsRegexError::Invalid {
                            pattern: self.src.to_owned(),
                            reason: "lone surrogate".into(),
                        }),
                    };
                }
                self.i += 1;
                Ok(Some('u'))
            }
            'c' => {
                if let Some(l) = self.peek(1).filter(char::is_ascii_alphabetic) {
                    self.i += 2;
                    return Ok(char::from_u32(l as u32 % 32));
                }
                Ok(Some('\\'))
            }
            '1'..='9' if !in_class => Err(JsRegexError::Backreference(self.src.to_owned())),
            'd' | 'D' | 'w' | 'W' | 's' | 'S' | 'b' | 'B' if !in_class => Ok(None),
            _ => {
                self.i += 1;
                Ok(Some(c))
            }
        }
    }

    fn escape_outside(&mut self) -> Result<(), JsRegexError> {
        let c = self.peek(0);
        let set = match c {
            Some('d') => Some(format!("[{JS_DIGIT}]")),
            Some('D') => Some(format!("[^{JS_DIGIT}]")),
            Some('w') => Some(format!("[{JS_WORD}]")),
            Some('W') => Some(format!("[^{JS_WORD}]")),
            Some('s') => Some(format!("[{JS_SPACE}]")),
            Some('S') => Some(format!("[^{JS_SPACE}]")),
            Some('b') => Some(r"(?-u:\b)".to_owned()),
            Some('B') => Some(r"(?-u:\B)".to_owned()),
            _ => None,
        };
        if let Some(s) = set {
            self.out.push_str(&s);
            self.i += 1;
            return Ok(());
        }
        if c == Some('k') && self.peek(1) == Some('<') {
            return Err(JsRegexError::Backreference(self.src.to_owned()));
        }
        if let Some(ch) = self.escape_char(false)? {
            self.out.push_str(&lit(ch));
        }
        Ok(())
    }

    /// A class, with the cursor just past `[`.
    fn class(&mut self) -> Result<(), JsRegexError> {
        let negate = self.peek(0) == Some('^');
        if negate {
            self.i += 1;
        }
        if self.peek(0) == Some(']') {
            // `[]` matches nothing, `[^]` matches anything.
            self.i += 1;
            self.out.push_str(if negate { "(?s:.)" } else { r"[^\x00-\x{10FFFF}]" });
            return Ok(());
        }
        let mut items = String::new();
        // The previous single character, for ranges.
        let mut prev: Option<char> = None;
        let mut pending_dash = false;
        loop {
            let Some(c) = self.peek(0) else {
                return Err(JsRegexError::Invalid {
                    pattern: self.src.to_owned(),
                    reason: "unterminated class".into(),
                });
            };
            if c == ']' {
                self.i += 1;
                break;
            }
            // One member: a character or a set escape.
            let (member, single) = if c == '\\' {
                self.i += 1;
                match self.peek(0) {
                    Some(k @ ('d' | 'w' | 's' | 'D' | 'W' | 'S')) => {
                        self.i += 1;
                        let set = match k {
                            'd' => JS_DIGIT.to_owned(),
                            'w' => JS_WORD.to_owned(),
                            's' => JS_SPACE.to_owned(),
                            'D' => format!("[^{JS_DIGIT}]"),
                            'W' => format!("[^{JS_WORD}]"),
                            _ => format!("[^{JS_SPACE}]"),
                        };
                        (set, None)
                    }
                    _ => {
                        let ch = self.escape_char(true)?.unwrap_or('\\');
                        (lit(ch), Some(ch))
                    }
                }
            } else {
                self.i += 1;
                (lit(c), Some(c))
            };
            if pending_dash {
                pending_dash = false;
                match (prev.take(), single) {
                    (Some(a), Some(b)) => {
                        if a > b {
                            return Err(JsRegexError::Invalid {
                                pattern: self.src.to_owned(),
                                reason: "range out of order".into(),
                            });
                        }
                        // Replace the previously written start with a range.
                        let start = lit(a);
                        let cut = items.len() - start.len();
                        items.truncate(cut);
                        let _ = write!(items, "{start}-{}", lit(b));
                        continue;
                    }
                    (_, _) => {
                        // A set escape next to `-`: the dash is literal.
                        items.push_str(&lit('-'));
                    }
                }
            }
            items.push_str(&member);
            prev = single;
            if self.peek(0) == Some('-') && self.peek(1) != Some(']') && prev.is_some() {
                self.i += 1;
                pending_dash = true;
            } else if self.peek(0) == Some('-') && prev.is_none() {
                // `[\w-x]`: the dash is literal.
                self.i += 1;
                items.push_str(&lit('-'));
            }
        }
        if pending_dash {
            items.push_str(&lit('-'));
        }
        let _ = write!(self.out, "[{}{items}]", if negate { "^" } else { "" });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is(src: &str, flags: &str, hay: &str) -> bool {
        compile(src, flags).unwrap().is_match(hay)
    }

    #[test]
    fn ascii_classes() {
        assert!(!is(r"^\w+$", "", "é"));
        assert!(is(r"^\w+$", "", "a_1"));
        assert!(!is(r"\d", "", "٣"));
        assert!(is(r"\bfoo\b", "", "a foo b"));
        assert!(is(r"\bfoo", "", "éfoo"));
        assert!(is(r"\s", "", "\u{a0}"));
        assert!(is(r"[\s]", "", "\u{feff}"));
        assert!(!is(r"\s", "", "\u{85}"));
        assert!(is(r"[^\w\s]", "", "é"));
    }

    #[test]
    fn dots_and_escapes() {
        assert!(!is(r"a.b", "", "a\u{2028}b"));
        assert!(is(r"a.b", "s", "a\nb"));
        assert!(is(r"\u00e9", "", "é"));
        assert!(is(r"\ud83d\ude00", "", "😀"));
        assert!(is(r"\e", "", "e"));
        assert!(is(r"a{", "", "a{"));
        assert!(is(r"{foo}", "", "{foo}"));
        assert!(is(r"a{2}", "", "aa"));
        assert!(is(r"\/x\/", "", "/x/"));
        assert!(is(r"[\w-]+", "", "a-b"));
        assert!(is(r"[a-z\-.]+", "", "a-."));
        assert!(is(r"[&~]+", "", "&~"));
        assert!(is(r"[\[\]]", "", "]"));
        assert!(is(r"#x", "", "#x"));
    }

    #[test]
    fn flags_and_refusals() {
        assert!(is("SELECT", "i", "select"));
        assert!(is("^b", "m", "a\nb"));
        assert!(!is("^b", "", "a\nb"));
        assert!(matches!(compile("(?!x)", ""), Err(JsRegexError::LookAround(_))));
        assert!(matches!(compile("(?<!x)y", ""), Err(JsRegexError::LookAround(_))));
        assert!(matches!(compile(r"(a)\1", ""), Err(JsRegexError::Backreference(_))));
        assert!(is("(?<name>a)", "", "a"));
        assert!(!is("[]", "", "a"));
        assert!(is("[^]", "", "\n"));
    }
}
