// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Size caps on tool results.

/// Appended when a result was cut. The model sees how much was left out.
pub const TRUNCATED: &str = "[truncated:";

/// `text` cut to at most `max` bytes on a char boundary, with a marker
/// line saying how many bytes were dropped. The marker is extra to `max`.
pub fn cap(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let cut = floor_boundary(text, max);
    let dropped = text.len() - cut;
    format!("{}\n{TRUNCATED} {dropped} more bytes]", &text[..cut])
}

/// `s` cut to `max` bytes with an ellipsis, for echoing model input.
pub(crate) fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    format!("{}...", &s[..floor_boundary(s, max)])
}

fn floor_boundary(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_table() {
        assert_eq!(cap("abc", 3), "abc");
        assert_eq!(cap("abcdef", 3), "abc\n[truncated: 3 more bytes]");
        // Never splits a char.
        assert_eq!(cap("ééé", 3), "é\n[truncated: 4 more bytes]");
        assert_eq!(clip("abcdef", 2), "ab...");
    }
}
