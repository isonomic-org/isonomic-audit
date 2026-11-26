// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Panics in authentication and verification code: input that reaches an
//! `unwrap` here takes the process down (a denial of service), and a
//! caught panic can skip the check that should have failed closed.

use super::skip_rust_path;
use crate::prelude::*;

pub struct RsPanicOnAuthPath;

impl Matcher for RsPanicOnAuthPath {
    fn slug(&self) -> &str {
        "rs-panic-on-auth-path"
    }
    fn description(&self) -> &str {
        "unwrap, expect and panic in Rust auth, session, token and signature code"
    }
    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }
    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }
    fn examples(&self) -> &[&str] {
        &[
            "let claims = decode(token).unwrap();",
            "let key = keys.get(kid).expect(\"known key\");",
            "panic!(\"bad signature\");",
            "unreachable!(\"session state\")",
        ]
    }
    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if skip_rust_path(file_path)
            || !jre!(r"(?:auth|session|token|login|credential|verif|signature|jwt|oauth|passkey|crypto|keychain|identity)", "i")
                .is_match(file_path)
        {
            return Vec::new();
        }
        regex_matcher(
            "rs-panic-on-auth-path",
            &[
                (jre!(r"\.unwrap\s*\(\s*\)"), ".unwrap() on an auth path"),
                (jre!(r"\.expect\s*\(\s*"), ".expect() on an auth path"),
                (
                    jre!(r"\b(?:panic|unreachable|todo|unimplemented)!\s*\("),
                    "panic macro on an auth path",
                ),
            ],
            content,
        )
    }
}
