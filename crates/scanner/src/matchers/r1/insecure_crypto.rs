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
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let mut out = regex_matcher(
            "insecure-crypto",
            &[
                (jre!(r#"createHash\s*\(\s*['"]md5['"]"#), "MD5 hash"),
                (jre!(r#"createHash\s*\(\s*['"]sha1['"]"#), "SHA1 hash"),
                (jre!(r"createCipher\s*\("), "deprecated createCipher (use createCipheriv)"),
                (jre!(r"DES|RC4|Blowfish", "i"), "weak cipher algorithm"),
                (jre!(r"\bmd5\s*\("), "MD5 function call"),
                (
                    jre!(r"===?\s*.{0,40}\bhmac\b|\bhmac\b.{0,40}===?"),
                    "Timing-unsafe HMAC comparison (use timingSafeEqual)",
                ),
                (
                    jre!(r"===?\s*.{0,40}\bdigest\b|\bdigest\b.{0,40}===?"),
                    "Timing-unsafe digest comparison",
                ),
                (
                    jre!(r"===?\s*.{0,40}\bsignature\b|\bsignature\b.{0,40}===?"),
                    "Timing-unsafe signature comparison",
                ),
            ],
            content,
        );
        let security_context = jre!(
            r"\b(token|secret|key|password|nonce|salt|session|csrf|auth|credential|hash)\b",
            "i"
        );
        if security_context.is_match(content) {
            out.extend(regex_matcher(
                "insecure-crypto",
                &[(jre!(r"Math\.random\s*\("), "Math.random in security context")],
                content,
            ));
        }
        out
    }
}
