// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/algorithm-confusion.ts`.

use crate::prelude::*;

pub struct AlgorithmConfusion;

impl Matcher for AlgorithmConfusion {
    fn slug(&self) -> &str {
        "algorithm-confusion"
    }

    fn description(&self) -> &str {
        "JWT verification without algorithm pinning — algorithm confusion attack risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx,lua}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const decoded = jwt.verify(token, secret);",
            "const result = await jwtVerify(token, key);",
            "const claims = verifyJwt(token, publicKey);",
            "local ok = jwt_obj:verify(secret, token)",
            "jwt.verify(token, key, { algorithms: [\"RS256\"] });",
            "await jwtVerify(token, jwks, { algorithm: \"HS256\" });",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        if !jre!(r"jwt\.verify|jwtVerify|verifyJwt|jwt_obj:verify|resty\.jwt").is_match(content) {
            return Vec::new();
        }
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if jre!(r"jwt\.verify|jwtVerify|verifyJwt|jwt_obj:verify").is_match(line) {
                let window = span(&lines, i, i + 5);
                let pinned = jre!(r"algorithms\s*:|algorithm\s*:|alg.*RS256|alg.*HS256|alg.*ES256")
                    .is_match(&window);
                let label = if pinned {
                    "JWT verification with algorithm pin (verify correct algorithm)"
                } else {
                    "JWT verification WITHOUT algorithm pinning — algorithm confusion risk"
                };
                out.push(hit_win("algorithm-confusion", &lines, i, 1, 4, label));
            }
        }
        out
    }
}
