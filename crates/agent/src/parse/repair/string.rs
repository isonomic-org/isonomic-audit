// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
// Port of R1-D1 (THIRD_PARTY_NOTICES.md), ISC licence.

//! Strings: `parseString` and `parseConcatenatedString`.

use super::util::*;
use super::{R, Repair};

impl Repair {
    /// `parseString(stopAtDelimiter, stopAtIndex)`.
    pub(super) fn parse_string(
        &mut self,
        stop_at_delimiter: bool,
        stop_at_index: Option<usize>,
    ) -> R<bool> {
        self.enter()?;
        let done = self.parse_string_at(stop_at_delimiter, stop_at_index)?;
        self.depth -= 1;
        Ok(done)
    }

    fn parse_string_at(
        &mut self,
        stop_at_delimiter: bool,
        stop_at_index: Option<usize>,
    ) -> R<bool> {
        let skip_escape_chars = self.is_cur('\\');
        if skip_escape_chars {
            self.i += 1;
        }
        let q = self.cur();
        if !is_quote(q) {
            return Ok(false);
        }
        let is_end_quote: fn(U) -> bool = if is_double_quote(q) {
            is_double_quote
        } else if is_single_quote(q) {
            is_single_quote
        } else if is_single_quote_like(q) {
            is_single_quote_like
        } else {
            is_double_quote_like
        };
        let i_before = self.i;
        let o_before = self.o.len();
        let mut s: Vec<u16> = vec![c('"')];
        self.i += 1;
        loop {
            if self.i >= self.len() {
                let i_prev = self.prev_non_whitespace_index(self.i as isize - 1);
                if !stop_at_delimiter && is_delimiter_char_at(self.char_at(i_prev)) {
                    self.i = i_before;
                    self.o.truncate(o_before);
                    return self.parse_string(true, None);
                }
                insert_before_last_whitespace(&mut s, "\"");
                self.o.append(&mut s);
                return Ok(true);
            }
            if Some(self.i) == stop_at_index {
                insert_before_last_whitespace(&mut s, "\"");
                self.o.append(&mut s);
                return Ok(true);
            }
            let u = self.cur();
            if is_end_quote(u) {
                let i_quote = self.i;
                let o_quote = s.len();
                s.push(c('"'));
                self.i += 1;
                self.o.extend_from_slice(&s);
                self.parse_whitespace_and_skip_comments(false);
                let next = self.cur();
                if stop_at_delimiter
                    || self.i >= self.len()
                    || is_delimiter(next)
                    || is_quote(next)
                    || is_digit(next)
                {
                    self.parse_concatenated_string()?;
                    return Ok(true);
                }
                let i_prev = self.prev_non_whitespace_index(i_quote as isize - 1);
                let prev = self.char_at(i_prev);
                if prev == Some(c(',')) {
                    self.i = i_before;
                    self.o.truncate(o_before);
                    return self.parse_string(false, usize::try_from(i_prev).ok());
                }
                if is_delimiter_char_at(prev) {
                    self.i = i_before;
                    self.o.truncate(o_before);
                    return self.parse_string(true, None);
                }
                self.o.truncate(o_before);
                self.i = i_quote + 1;
                s.insert(o_quote, c('\\'));
            } else if stop_at_delimiter && is_unquoted_string_delimiter(u) {
                if self.i > 0
                    && self.at(self.i - 1) == Some(c(':'))
                    && is_url_start(&self.t[i_before + 1..(self.i + 2).min(self.len())])
                {
                    while self.i < self.len() && is_url_char(self.cur()) {
                        s.push(self.t[self.i]);
                        self.i += 1;
                    }
                }
                insert_before_last_whitespace(&mut s, "\"");
                self.o.append(&mut s);
                self.parse_concatenated_string()?;
                return Ok(true);
            } else if u == Some(c('\\')) {
                let ch = self.at(self.i + 1);
                let simple = ch.is_some_and(|ch| "\"\\/bfnrt".encode_utf16().any(|e| e == ch));
                if simple {
                    s.extend_from_slice(&self.t[self.i..self.i + 2]);
                    self.i += 2;
                } else if ch == Some(c('u')) {
                    let mut j = 2;
                    while j < 6 && is_hex(self.at(self.i + j)) {
                        j += 1;
                    }
                    if j == 6 {
                        s.extend_from_slice(&self.t[self.i..self.i + 6]);
                        self.i += 6;
                    } else if self.i + j >= self.len() {
                        self.i = self.len();
                    } else {
                        let end = (self.i + 6).min(self.len());
                        let chars = String::from_utf16_lossy(&self.t[self.i..end]);
                        return Err(self.err(&format!("Invalid unicode character \"{chars}\"")));
                    }
                } else if ch == Some(c('\n')) {
                    s.extend("\\n".encode_utf16());
                    self.i += 2;
                } else {
                    if let Some(ch) = ch {
                        s.push(ch);
                    }
                    self.i += 2;
                }
            } else {
                let ch = u.expect("inside the text");
                if ch == c('"') && self.at(self.i.wrapping_sub(1)) != Some(c('\\')) {
                    s.extend("\\\"".encode_utf16());
                } else if is_control_character(ch) {
                    let e = match ch {
                        0x08 => "\\b",
                        0x0c => "\\f",
                        0x0a => "\\n",
                        0x0d => "\\r",
                        _ => "\\t",
                    };
                    s.extend(e.encode_utf16());
                } else {
                    if !is_valid_string_character(ch) {
                        let mut q = Vec::new();
                        js_stringify(&[ch], &mut q);
                        let q = String::from_utf16_lossy(&q);
                        return Err(self.err(&format!("Invalid character {q}")));
                    }
                    s.push(ch);
                }
                self.i += 1;
            }
            if skip_escape_chars {
                self.skip_character('\\');
            }
        }
    }

    pub(super) fn parse_concatenated_string(&mut self) -> R<bool> {
        let mut processed = false;
        self.parse_whitespace_and_skip_comments(true);
        while self.is_cur('+') {
            processed = true;
            self.i += 1;
            self.parse_whitespace_and_skip_comments(true);
            strip_last_occurrence(&mut self.o, c('"'), true);
            let start = self.o.len();
            if self.parse_string(false, None)? {
                if start < self.o.len() {
                    self.o.remove(start);
                }
            } else {
                insert_before_last_whitespace(&mut self.o, "\"");
            }
        }
        Ok(processed)
    }
}
