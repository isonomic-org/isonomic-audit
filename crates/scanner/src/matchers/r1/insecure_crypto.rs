// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/insecure-crypto.ts`.

use crate::prelude::*;

pub struct InsecureCrypto;

impl Matcher for InsecureCrypto {
    fn slug(&self) -> &str {
        "insecure-crypto"
    }

    fn description(&self) -> &str {
        "Weak cryptographic algorithms and insecure random number generation"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "crypto.createHash(\"md5\").update(s).digest();",
            "crypto.createHash('sha1').update(s);",
            "crypto.createCipher(\"aes\", key);",
            "const cipher = \"DES\";",
            "const algo = \"RC4\";",
            "const algo = \"Blowfish\";",
            "const h = md5(input);",
            "if (computed === hmac) { ok(); }",
            "if (digest === expected) { return; }",
            "if (signature == provided) { return; }",
            "const token = Math.random().toString(36);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const results = regexMatcher(       "ins
        let _ = (content, file_path);
        Vec::new()
    }
}
