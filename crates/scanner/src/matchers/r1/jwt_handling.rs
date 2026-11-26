// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/jwt-handling.ts`.
// generated

use crate::prelude::*;

pub struct JwtHandling;

impl Matcher for JwtHandling {
    fn slug(&self) -> &str {
        "jwt-handling"
    }

    fn description(&self) -> &str {
        "JWT signing, verification, and cookie-based session handling"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "import { jwtVerify } from \"jose\"; await jwtVerify(token, key);",
            "import jwt from \"jsonwebtoken\"; jwt.verify(token, key);",
            "await verifyJwt(token); // jwt",
            "import { SignJWT } from \"jose\"; new SignJWT({}).sign(key);",
            "import jwt from \"jsonwebtoken\"; jwt.sign(payload, key);",
            "const j = jwtSign(payload); // jwt",
            "const j = createBypassJwt(uid); // jwt",
            "import { jwtDecrypt } from \"jose\"; await jwtDecrypt(token, key);",
            "import { EncryptJWT } from \"jose\"; new EncryptJWT({}).encrypt(key);",
            "const opts = { cookie: { secret: \"x\" } }; // jwt",
            "const c = SESSION_COOKIE; // jwt",
            "const c = USER_CACHE_COOKIE; // jwt",
            "await refreshToken(); // jwt",
            "force_refresh_access_token(); // jwt",
            "const t = jwt.sign(p, k, { algorithm: \"none\" });",
            "const t = jwt.sign(p, k, { alg: \"none\" });",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        if jre!(r"node_modules").is_match(file_path) {
            return Vec::new();
        }
        if !jre!(r"jwt|jose|jsonwebtoken|token|session[\w\s]{0,20}cookie", "i").is_match(content) {
            return Vec::new();
        }
        regex_matcher(
            "jwt-handling",
            &[
                (
                    jre!(r"jwtVerify|jwt\.verify|verifyJwt"),
                    "JWT verification (verify algorithm pinning)",
                ),
                (
                    jre!(r"SignJWT|jwt\.sign|jwtSign|createBypassJwt"),
                    "JWT signing (verify key management)",
                ),
                (jre!(r"jwtDecrypt|jwtEncrypt|EncryptJWT"), "JWT encryption (verify algorithm)"),
                (
                    jre!(r"cookie.*secret|SESSION_COOKIE|USER_CACHE_COOKIE"),
                    "Session cookie handling",
                ),
                (
                    jre!(r"refreshToken|force_refresh_access_token"),
                    "Token refresh logic (verify validation)",
                ),
                (
                    jre!(r"algorithm.{0,40}none|alg.{0,40}none", "i"),
                    "JWT 'none' algorithm (CRITICAL if not test)",
                ),
            ],
            content,
        )
    }
}
