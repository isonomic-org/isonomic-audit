// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C8's ten general Rust detectors (spec 5.10): the name, severity and
//! message each has there.

/// C8's severities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Critical,
    Medium,
    Enhancement,
}

#[derive(Clone, Copy, Debug)]
pub struct Detector {
    pub id: &'static str,
    pub severity: Severity,
    pub message: &'static str,
}

const fn d(id: &'static str, severity: Severity, message: &'static str) -> Detector {
    Detector { id, severity, message }
}

pub const UNSAFE_UNWRAP: &str = "unsafe-unwrap";
pub const UNSAFE_EXPECT: &str = "unsafe-expect";
pub const EMPTY_EXPECT: &str = "empty-expect";
pub const AVOID_PANIC_ERROR: &str = "avoid-panic-error";
pub const AVOID_UNSAFE_BLOCK: &str = "avoid-unsafe-block";
pub const OVERFLOW_CHECK: &str = "overflow-check";
pub const DIVIDE_BEFORE_MULTIPLY: &str = "divide-before-multiply";
pub const INCORRECT_EXPONENTIATION: &str = "incorrect-exponentiation";
pub const ASSERT_VIOLATION: &str = "assert-violation";
pub const KNOWN_VULNERABILITIES: &str = "known-vulnerabilities";

pub const DETECTORS: &[Detector] = &[
    d(UNSAFE_UNWRAP, Severity::Medium, "Unsafe usage of `unwrap`"),
    d(UNSAFE_EXPECT, Severity::Medium, "Unsafe usage of `expect`"),
    d(EMPTY_EXPECT, Severity::Medium, "`.expect()` called with an empty string message"),
    d(
        AVOID_PANIC_ERROR,
        Severity::Enhancement,
        "The panic! macro is used in a function that returns Result. Consider using the ? \
         operator or return Err() instead.",
    ),
    d(
        AVOID_UNSAFE_BLOCK,
        Severity::Enhancement,
        "Avoid using unsafe blocks as it may lead to undefined behavior",
    ),
    d(OVERFLOW_CHECK, Severity::Critical, "Use `overflow-checks = true` in Cargo.toml profile"),
    d(
        DIVIDE_BEFORE_MULTIPLY,
        Severity::Medium,
        "Division before multiplication might result in a loss of precision",
    ),
    d(
        INCORRECT_EXPONENTIATION,
        Severity::Critical,
        "'^' It is not an exponential operator. It is a bitwise XOR.",
    ),
    d(
        ASSERT_VIOLATION,
        Severity::Enhancement,
        "Assert causes panic. Instead, return a proper error.",
    ),
    d(
        KNOWN_VULNERABILITIES,
        Severity::Medium,
        "This dependency has known vulnerabilities. Consider updating it or removing it.",
    ),
];

pub fn detector(id: &str) -> Option<&'static Detector> {
    DETECTORS.iter().find(|d| d.id == id)
}

/// One place a detector fired. Lines are 1-based.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct Hit {
    pub detector: String,
    pub line: u32,
    pub end_line: u32,
    /// The detector's message, or the more specific one it gives.
    pub message: String,
}

impl Hit {
    pub fn new(id: &'static str, line: u32, end_line: u32) -> Hit {
        let message = detector(id).map_or("", |d| d.message).to_owned();
        Hit { detector: id.to_owned(), line, end_line: end_line.max(line), message }
    }
}
