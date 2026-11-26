// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/cors-wildcard.ts`.
// generated

use crate::prelude::*;

pub struct CorsWildcard;

impl Matcher for CorsWildcard {
    fn slug(&self) -> &str {
        "cors-wildcard"
    }

    fn description(&self) -> &str {
        "CORS wildcard or dynamic origin reflection without validation"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx,lua,go,conf}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "res.setHeader(\"Access-Control-Allow-Origin\", \"*\");",
            "headers: { \"Access-Control-Allow-Origin\": \"*\" }",
            "res.setHeader(\"Access-Control-Allow-Origin\", req.headers.origin);",
            "headers[\"Access-Control-Allow-Origin\"] = origin;",
            "headers[\"Access-Control-Allow-Credentials\"] = \"true\"; headers[\"Access-Control-Allow-Origin\"] = origin;",
            "app.use(cors({ origin: true, credentials: true }));",
            "add_header Access-Control-Allow-Origin $http_origin;",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "cors-wildcard",
            &[
                (jre!(r"Access-Control-Allow-Origin.*\*"), "CORS wildcard origin"),
                (
                    jre!(
                        r"Access-Control-Allow-Origin.*req\.headers\.origin|Access-Control-Allow-Origin.*origin"
                    ),
                    "CORS origin reflection (verify validation)",
                ),
                (
                    jre!(
                        r"Access-Control-Allow-Credentials.*true.*Allow-Origin|Allow-Origin.*Allow-Credentials.*true",
                        "i"
                    ),
                    "CORS credentials + origin (dangerous combo)",
                ),
                (
                    jre!(r"cors\s*\(\s*\{.*origin:\s*true"),
                    "CORS middleware with origin: true (reflects all)",
                ),
                (
                    jre!(r"add_header\s+Access-Control-Allow-Origin\s+\$http_origin"),
                    "Nginx CORS origin reflection",
                ),
            ],
            content,
        )
    }
}
