// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Unsafe blocks and FFI boundaries: where Rust's guarantees stop and
//! input reaching raw pointers, lengths or C strings becomes memory unsafety.

use super::skip_rust_path;
use crate::prelude::*;

pub struct RsUnsafeFfi;

impl Matcher for RsUnsafeFfi {
    fn slug(&self) -> &str {
        "rs-unsafe-ffi"
    }
    fn description(&self) -> &str {
        "Rust unsafe blocks, raw-pointer conversions and FFI boundaries"
    }
    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }
    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }
    fn examples(&self) -> &[&str] {
        &[
            "let s = unsafe { std::str::from_utf8_unchecked(buf) };",
            "unsafe fn read_header(p: *const u8) -> u32 {",
            "extern \"C\" fn on_event(ctx: *mut c_void) {",
            "#[no_mangle]",
            "let name = CStr::from_ptr(raw);",
            "let bytes = slice::from_raw_parts(ptr, len);",
            "let f: fn() = std::mem::transmute(addr);",
            "unsafe impl Send for Handle {}",
        ]
    }
    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if skip_rust_path(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-unsafe-ffi",
            &[
                (jre!(r"\bunsafe\s*\{"), "unsafe block"),
                (jre!(r"\bunsafe\s+(?:extern\s+\S+\s+)?fn\b"), "unsafe fn"),
                (jre!(r"\bunsafe\s+impl\b"), "unsafe impl (Send/Sync claim)"),
                (jre!(r#"\bextern\s+"C(?:-unwind)?"\s*(?:fn|\{)"#), "extern \"C\" boundary"),
                (jre!(r"#\[\s*(?:unsafe\s*\(\s*)?no_mangle"), "#[no_mangle] export"),
                (
                    jre!(r"\bCStr::from_ptr\s*\(|\bCString::from_raw\s*\("),
                    "C string from raw pointer",
                ),
                (
                    jre!(r"\bslice::from_raw_parts(?:_mut)?\s*\(|\bfrom_utf8_unchecked\s*\("),
                    "slice or str from raw parts",
                ),
                (jre!(r"\bmem::transmute\b|\btransmute::<"), "mem::transmute"),
            ],
            content,
        )
    }
}
