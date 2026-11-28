// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
// Port of R1-D1 (THIRD_PARTY_NOTICES.md), ISC licence.

//! Tolerant JSON repair: a line-for-line port of the repair function R1
//! runs on a findings block that strict JSON parsing refused (R1-D1 at the
//! version R1 pins). It works on UTF-16 code units, as the original does,
//! so positions and every repair match.

mod string;
mod util;

use thiserror::Error;
use util::*;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message} at position {position}")]
pub struct RepairError {
    pub message: String,
    pub position: usize,
}

/// Repairs `text` into a JSON document, or fails as the original does.
pub fn json_repair(text: &str) -> Result<String, RepairError> {
    let mut r = Repair { t: text.encode_utf16().collect(), i: 0, o: Vec::new(), depth: 0 };
    r.run()?;
    Ok(String::from_utf16_lossy(&r.o))
}

struct Repair {
    t: Vec<u16>,
    i: usize,
    o: Vec<u16>,
    depth: usize,
}

/// R1-D1 recurses without bound on some inputs and its host turns that into
/// a catchable error. Here the same inputs fail at this depth instead.
const MAX_DEPTH: usize = 128;

type R<T> = Result<T, RepairError>;

impl Repair {
    fn at(&self, i: usize) -> U {
        self.t.get(i).copied()
    }

    fn cur(&self) -> U {
        self.at(self.i)
    }

    fn is_cur(&self, ch: char) -> bool {
        self.cur() == Some(c(ch))
    }

    fn len(&self) -> usize {
        self.t.len()
    }

    fn push(&mut self, s: &str) {
        self.o.extend(s.encode_utf16());
    }

    fn run(&mut self) -> R<()> {
        self.parse_markdown_code_block(&["```", "[```", "{```"]);
        if !self.parse_value()? {
            return Err(self.err_unexpected_end());
        }
        self.parse_markdown_code_block(&["```", "```]", "```}"]);
        let processed_comma = self.parse_character(',');
        if processed_comma {
            self.parse_whitespace_and_skip_comments(true);
        }
        if is_start_of_value(self.cur()) && ends_with_comma_or_newline(&self.o) {
            if !processed_comma {
                insert_before_last_whitespace(&mut self.o, ",");
            }
            self.parse_newline_delimited_json()?;
        } else if processed_comma {
            strip_last_occurrence(&mut self.o, c(','), false);
        }
        while self.is_cur('}') || self.is_cur(']') {
            self.i += 1;
            self.parse_whitespace_and_skip_comments(true);
        }
        if self.i >= self.len() {
            return Ok(());
        }
        Err(self.err_unexpected_character())
    }

    /// One level deeper, or the error R1-D1's host raises on a full stack.
    fn enter(&mut self) -> R<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.err("Maximum call stack size exceeded"));
        }
        Ok(())
    }

    fn parse_value(&mut self) -> R<bool> {
        self.enter()?;
        self.parse_whitespace_and_skip_comments(true);
        let processed = self.parse_object()?
            || self.parse_array()?
            || self.parse_string(false, None)?
            || self.parse_number()
            || self.parse_keywords()
            || self.parse_unquoted_string(false)?
            || self.parse_regex();
        self.parse_whitespace_and_skip_comments(true);
        self.depth -= 1;
        Ok(processed)
    }

    fn parse_whitespace_and_skip_comments(&mut self, skip_newline: bool) -> bool {
        let start = self.i;
        self.parse_whitespace(skip_newline);
        loop {
            let mut changed = self.parse_comment();
            if changed {
                changed = self.parse_whitespace(skip_newline);
            }
            if !changed {
                break;
            }
        }
        self.i > start
    }

    fn parse_whitespace(&mut self, skip_newline: bool) -> bool {
        let mut any = false;
        loop {
            let u = self.cur();
            let ws = if skip_newline { is_whitespace(u) } else { is_whitespace_except_newline(u) };
            if ws {
                self.o.push(u.expect("whitespace is a unit"));
            } else if is_special_whitespace(u) {
                self.o.push(c(' '));
            } else {
                break;
            }
            self.i += 1;
            any = true;
        }
        any
    }

    fn parse_comment(&mut self) -> bool {
        if self.is_cur('/') && self.at(self.i + 1) == Some(c('*')) {
            while self.i < self.len()
                && !(self.at(self.i) == Some(c('*')) && self.at(self.i + 1) == Some(c('/')))
            {
                self.i += 1;
            }
            self.i += 2;
            return true;
        }
        if self.is_cur('/') && self.at(self.i + 1) == Some(c('/')) {
            while self.i < self.len() && !self.is_cur('\n') {
                self.i += 1;
            }
            return true;
        }
        false
    }

    fn parse_markdown_code_block(&mut self, blocks: &[&str]) -> bool {
        if self.skip_markdown_code_block(blocks) {
            if is_function_name_char_start(self.cur()) {
                while self.i < self.len() && is_function_name_char(self.cur()) {
                    self.i += 1;
                }
            }
            self.parse_whitespace_and_skip_comments(true);
            return true;
        }
        false
    }

    fn skip_markdown_code_block(&mut self, blocks: &[&str]) -> bool {
        self.parse_whitespace(true);
        for block in blocks {
            let b: Vec<u16> = block.encode_utf16().collect();
            let end = self.i + b.len();
            if self.t.get(self.i..end.min(self.len())) == Some(&b[..]) {
                self.i = end;
                return true;
            }
        }
        false
    }

    fn parse_character(&mut self, ch: char) -> bool {
        if self.is_cur(ch) {
            self.o.push(c(ch));
            self.i += 1;
            return true;
        }
        false
    }

    fn skip_character(&mut self, ch: char) -> bool {
        if self.is_cur(ch) {
            self.i += 1;
            return true;
        }
        false
    }

    fn skip_ellipsis(&mut self) -> bool {
        self.parse_whitespace_and_skip_comments(true);
        if self.is_cur('.')
            && self.at(self.i + 1) == Some(c('.'))
            && self.at(self.i + 2) == Some(c('.'))
        {
            self.i += 3;
            self.parse_whitespace_and_skip_comments(true);
            self.skip_character(',');
            return true;
        }
        false
    }

    fn parse_object(&mut self) -> R<bool> {
        if !self.is_cur('{') {
            return Ok(false);
        }
        self.push("{");
        self.i += 1;
        self.parse_whitespace_and_skip_comments(true);
        if self.skip_character(',') {
            self.parse_whitespace_and_skip_comments(true);
        }
        let mut initial = true;
        while self.i < self.len() && !self.is_cur('}') {
            if !initial {
                if !self.parse_character(',') {
                    insert_before_last_whitespace(&mut self.o, ",");
                }
                self.parse_whitespace_and_skip_comments(true);
            } else {
                initial = false;
            }
            self.skip_ellipsis();
            let key = self.parse_string(false, None)? || self.parse_unquoted_string(true)?;
            if !key {
                let u = self.cur();
                if u.is_none() || matches!(u, Some(0x7d | 0x7b | 0x5d | 0x5b)) {
                    strip_last_occurrence(&mut self.o, c(','), false);
                } else {
                    return Err(self.err("Object key expected"));
                }
                break;
            }
            self.parse_whitespace_and_skip_comments(true);
            let colon = self.parse_character(':');
            let truncated = self.i >= self.len();
            if !colon {
                if is_start_of_value(self.cur()) || truncated {
                    insert_before_last_whitespace(&mut self.o, ":");
                } else {
                    return Err(self.err("Colon expected"));
                }
            }
            if !self.parse_value()? {
                if colon || truncated {
                    self.push("null");
                } else {
                    return Err(self.err("Colon expected"));
                }
            }
        }
        if self.is_cur('}') {
            self.push("}");
            self.i += 1;
        } else {
            insert_before_last_whitespace(&mut self.o, "}");
        }
        Ok(true)
    }

    fn parse_array(&mut self) -> R<bool> {
        if !self.is_cur('[') {
            return Ok(false);
        }
        self.push("[");
        self.i += 1;
        self.parse_whitespace_and_skip_comments(true);
        if self.skip_character(',') {
            self.parse_whitespace_and_skip_comments(true);
        }
        let mut initial = true;
        while self.i < self.len() && !self.is_cur(']') {
            if !initial {
                if !self.parse_character(',') {
                    insert_before_last_whitespace(&mut self.o, ",");
                }
            } else {
                initial = false;
            }
            self.skip_ellipsis();
            if !self.parse_value()? {
                strip_last_occurrence(&mut self.o, c(','), false);
                break;
            }
        }
        if self.is_cur(']') {
            self.push("]");
            self.i += 1;
        } else {
            insert_before_last_whitespace(&mut self.o, "]");
        }
        Ok(true)
    }

    fn parse_newline_delimited_json(&mut self) -> R<()> {
        let mut initial = true;
        let mut processed = true;
        while processed {
            if !initial {
                if !self.parse_character(',') {
                    insert_before_last_whitespace(&mut self.o, ",");
                }
            } else {
                initial = false;
            }
            processed = self.parse_value()?;
        }
        strip_last_occurrence(&mut self.o, c(','), false);
        let mut wrapped: Vec<u16> = "[\n".encode_utf16().collect();
        wrapped.append(&mut self.o);
        wrapped.extend("\n]".encode_utf16());
        self.o = wrapped;
        Ok(())
    }

    fn parse_number(&mut self) -> bool {
        let start = self.i;
        if self.is_cur('-') {
            self.i += 1;
            if self.at_end_of_number() {
                self.repair_number_ending(start);
                return true;
            }
            if !is_digit(self.cur()) {
                self.i = start;
                return false;
            }
        }
        while is_digit(self.cur()) {
            self.i += 1;
        }
        if self.is_cur('.') {
            self.i += 1;
            if self.at_end_of_number() {
                self.repair_number_ending(start);
                return true;
            }
            if !is_digit(self.cur()) {
                self.i = start;
                return false;
            }
            while is_digit(self.cur()) {
                self.i += 1;
            }
        }
        if self.is_cur('e') || self.is_cur('E') {
            self.i += 1;
            if self.is_cur('-') || self.is_cur('+') {
                self.i += 1;
            }
            if self.at_end_of_number() {
                self.repair_number_ending(start);
                return true;
            }
            if !is_digit(self.cur()) {
                self.i = start;
                return false;
            }
            while is_digit(self.cur()) {
                self.i += 1;
            }
        }
        if !self.at_end_of_number() {
            self.i = start;
            return false;
        }
        if self.i > start {
            let num = self.t[start..self.i].to_vec();
            let leading_zero = num.len() >= 2 && num[0] == c('0') && is_digit(Some(num[1]));
            if leading_zero {
                self.o.push(c('"'));
                self.o.extend_from_slice(&num);
                self.o.push(c('"'));
            } else {
                self.o.extend_from_slice(&num);
            }
            return true;
        }
        false
    }

    fn parse_keywords(&mut self) -> bool {
        [("true", "true"), ("false", "false"), ("null", "null")]
            .into_iter()
            .chain([("True", "true"), ("False", "false"), ("None", "null")])
            .any(|(name, value)| self.parse_keyword(name, value))
    }

    fn parse_keyword(&mut self, name: &str, value: &str) -> bool {
        let n: Vec<u16> = name.encode_utf16().collect();
        if self.t.get(self.i..self.i + n.len()) == Some(&n[..]) {
            self.push(value);
            self.i += n.len();
            return true;
        }
        false
    }

    fn parse_unquoted_string(&mut self, is_key: bool) -> R<bool> {
        let start = self.i;
        if is_function_name_char_start(self.cur()) {
            while self.i < self.len() && is_function_name_char(self.cur()) {
                self.i += 1;
            }
            let mut j = self.i;
            while is_whitespace(self.at(j)) {
                j += 1;
            }
            if self.at(j) == Some(c('(')) {
                self.i = j + 1;
                self.parse_value()?;
                if self.is_cur(')') {
                    self.i += 1;
                    if self.is_cur(';') {
                        self.i += 1;
                    }
                }
                return Ok(true);
            }
        }
        while self.i < self.len()
            && !is_unquoted_string_delimiter(self.cur())
            && !is_quote(self.cur())
            && (!is_key || !self.is_cur(':'))
        {
            self.i += 1;
        }
        if self.i > 0
            && self.at(self.i - 1) == Some(c(':'))
            && is_url_start(&self.t[start..(self.i + 2).min(self.len())])
        {
            while self.i < self.len() && is_url_char(self.cur()) {
                self.i += 1;
            }
        }
        if self.i > start {
            while self.i > 0 && is_whitespace(self.at(self.i - 1)) {
                self.i -= 1;
            }
            let symbol = self.t[start..self.i].to_vec();
            if symbol == "undefined".encode_utf16().collect::<Vec<_>>() {
                self.push("null");
            } else {
                js_stringify(&symbol, &mut self.o);
            }
            if self.is_cur('"') {
                self.i += 1;
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn parse_regex(&mut self) -> bool {
        if !self.is_cur('/') {
            return false;
        }
        let start = self.i;
        self.i += 1;
        while self.i < self.len() && (!self.is_cur('/') || self.at(self.i - 1) == Some(c('\\'))) {
            self.i += 1;
        }
        self.i += 1;
        let end = self.i.min(self.len());
        let lit = self.t[start..end].to_vec();
        js_stringify(&lit, &mut self.o);
        true
    }

    /// `text.charAt(i)`: `None` stands for `""` (see
    /// [`is_delimiter_char_at`]).
    fn char_at(&self, i: isize) -> U {
        usize::try_from(i).ok().and_then(|i| self.at(i))
    }

    fn prev_non_whitespace_index(&self, start: isize) -> isize {
        let mut prev = start;
        while prev > 0 && is_whitespace(self.char_at(prev)) {
            prev -= 1;
        }
        prev
    }

    fn at_end_of_number(&self) -> bool {
        self.i >= self.len() || is_delimiter(self.cur()) || is_whitespace(self.cur())
    }

    fn repair_number_ending(&mut self, start: usize) {
        let part = self.t[start..self.i].to_vec();
        self.o.extend_from_slice(&part);
        self.o.push(c('0'));
    }

    fn err(&self, message: &str) -> RepairError {
        RepairError { message: message.to_owned(), position: self.i }
    }

    fn err_unexpected_end(&self) -> RepairError {
        RepairError { message: "Unexpected end of json string".to_owned(), position: self.len() }
    }

    fn err_unexpected_character(&self) -> RepairError {
        let mut q = Vec::new();
        js_stringify(&[self.t[self.i]], &mut q);
        self.err(&format!("Unexpected character {}", String::from_utf16_lossy(&q)))
    }
}
