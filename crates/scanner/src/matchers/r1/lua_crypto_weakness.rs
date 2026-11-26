// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/lua-crypto-weakness.ts`.
// generated

use crate::prelude::*;

pub struct LuaCryptoWeakness;

impl Matcher for LuaCryptoWeakness {
    fn slug(&self) -> &str {
        "lua-crypto-weakness"
    }

    fn description(&self) -> &str {
        "Weak crypto patterns in Lua — hardcoded IVs, ECB mode, timing-unsafe comparisons"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.lua"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "local cipher = aes:new(key, \"cbc\", \"ecb\")",
            "if computed_hmac == provided_hmac then end",
            "if hmac_value == header_token then return true end",
            "if hash_value == expected_hash then end",
            "local digest = md5(payload)",
            "local h = ngx.sha1(data)",
            "local iv = \"0123456789abcdef\"",
            "local d = ngx.md5(payload)",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.lua$|_spec\.lua$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "lua-crypto-weakness",
            &[
                (jre!(r"aes.{0,40}ecb|ecb.{0,40}aes", "i"), "AES ECB mode (no IV, deterministic)"),
                (
                    jre!(r"==\s*.{0,40}hmac|hmac.{0,40}=="),
                    "Timing-unsafe HMAC comparison (use constant-time)",
                ),
                (jre!(r"==\s*.{0,40}hash|hash.{0,40}=="), "Timing-unsafe hash comparison"),
                (jre!(r"md5\s*\(|\.md5"), "MD5 usage"),
                (jre!(r"sha1\s*\(|\.sha1\b"), "SHA1 usage"),
                (jre!(r#"local\s+iv\s*=\s*["']"#), "Hardcoded IV value"),
            ],
            content,
        )
    }
}
