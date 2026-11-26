// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Secrets compared with `==`: the comparison returns at the first
//! differing byte, so its timing leaks how much of a guess was right.

use super::skip_rust_path;
use crate::prelude::*;

pub struct RsSecretCompare;

const SECRET: &str =
    r"(?:token|secret|signature|sig|hmac|mac|digest|password|passwd|api_?key|nonce|otp|hash)";

fn constant_time(line: &str) -> bool {
    jre!(r"\bct_eq\b|constant_time|ConstantTimeEq|\bsubtle::|verify_slice|verify_truncated_left|ring::constant_time")
        .is_match(line)
}

fn eq_secret(line: &str) -> bool {
    let re = jre_dyn!(
        format!(
            r"(?:\b\w*{SECRET}\w*(?:\(\))?(?:\.as_(?:bytes|ref|str)\(\))?\s*[=!]=[^=])|(?:[=!]=\s*&?\s*\w*{SECRET}\w*)"
        ),
        "i"
    );
    re.is_match(line) && !constant_time(line)
}

fn eq_call(line: &str) -> bool {
    let re = jre_dyn!(
        format!(r"\w*{SECRET}\w*(?:\.as_(?:bytes|ref|str)\(\))?\s*\.\s*(?:eq|ne)\s*\("),
        "i"
    );
    re.is_match(line) && !constant_time(line)
}

impl Matcher for RsSecretCompare {
    fn slug(&self) -> &str {
        "rs-secret-compare"
    }
    fn description(&self) -> &str {
        "Rust secret, token or MAC comparison without a constant-time check"
    }
    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }
    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }
    fn examples(&self) -> &[&str] {
        &[
            "if provided_token == expected_token {",
            "if sig != computed {",
            "return computed_mac == tag;",
            "if api_key.as_bytes() == header {",
            "if expected_digest.eq(&got) {",
        ]
    }
    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if skip_rust_path(file_path) {
            return Vec::new();
        }
        line_matcher(
            "rs-secret-compare",
            &[(&eq_secret, "== / != on a secret value"), (&eq_call, ".eq() on a secret value")],
            content,
        )
    }
}
