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
        // PORT-PENDING: statement const hasJwtVerify = /jwt\.verify|jwtVer
        let _ = (content, file_path);
        Vec::new()
    }
}
