// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! R1's `formatters.ts` colours and helpers. Isonomic change: colours are
//! written only to a terminal, and never when `NO_COLOR` is set.

use std::io::IsTerminal;
use std::sync::OnceLock;

fn on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none())
}

macro_rules! colour {
    ($($name:ident = $code:expr),* $(,)?) => {
        $(
            #[allow(non_snake_case)]
            pub fn $name() -> &'static str {
                if on() { $code } else { "" }
            }
        )*
    };
}

colour! {
    RESET = "\x1b[0m",
    BOLD = "\x1b[1m",
    DIM = "\x1b[2m",
    RED = "\x1b[31m",
    GREEN = "\x1b[32m",
    YELLOW = "\x1b[33m",
    CYAN = "\x1b[36m",
    MAGENTA = "\x1b[35m",
    GREY = "\x1b[90m",
}

/// R1's `severityColor`.
pub fn severity_color(s: isonomic_audit_core::types::Severity) -> &'static str {
    use isonomic_audit_core::types::Severity as S;
    match s {
        S::Critical => RED(),
        S::High => YELLOW(),
        S::Medium => CYAN(),
        S::HighBug | S::Bug => MAGENTA(),
        S::Low => GREY(),
    }
}

/// The metrics palette, empty when colour is off.
pub fn palette() -> isonomic_audit_report::metrics::Palette {
    if on() { isonomic_audit_report::metrics::Palette::ANSI } else { Default::default() }
}

/// Whether stderr is a terminal (progress redraws).
pub fn tty() -> bool {
    std::io::stderr().is_terminal()
}

/// R1's `pad`: right-pad to a visible width, ignoring ANSI escapes.
pub fn pad(s: &str, width: usize) -> String {
    let mut visible = 0;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            for d in chars.by_ref() {
                if d == 'm' {
                    break;
                }
            }
        } else {
            visible += c.len_utf16();
        }
    }
    if visible >= width { s.to_owned() } else { format!("{s}{}", " ".repeat(width - visible)) }
}

/// R1's `formatDuration`.
pub fn format_duration(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    if s < 60 {
        return format!("{s}s");
    }
    let (m, rs) = (s / 60, s % 60);
    if m < 60 {
        return format!("{m}m {rs}s");
    }
    format!("{}h {}m", m / 60, m % 60)
}

/// JavaScript's `Number.prototype.toFixed` for the small values printed here.
pub fn to_fixed(v: f64, digits: usize) -> String {
    format!("{v:.digits$}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(pad("\x1b[1mab\x1b[0m", 4), "\x1b[1mab\x1b[0m  ");
        assert_eq!(pad("abcdef", 3), "abcdef");
        assert_eq!(format_duration(59_999), "59s");
        assert_eq!(format_duration(61_000), "1m 1s");
        assert_eq!(format_duration(3_720_000), "1h 2m");
    }
}
