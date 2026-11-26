// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rs-warp-filter.ts`.
// generated

use crate::prelude::*;

pub struct RsWarpFilter;

impl Matcher for RsWarpFilter {
    fn slug(&self) -> &str {
        "rs-warp-filter"
    }

    fn description(&self) -> &str {
        "Warp filter compositions (gated on Warp)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["warp"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "let route = warp::path!(\"hello\" / String);",
            "warp::path!(\"api\" / \"v1\" / \"users\")",
            "let users = warp::get();",
            "warp::post()",
            "warp::delete()",
            ".and_then(handle_request)",
            ".and(warp::filters::body::json())",
            "let api = warp::path!(\"login\").and(warp::post()).and(warp::filters::body::json()).and_then(login);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|examples)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-warp-filter",
            &[
                (jre!(r"\bwarp::path!\s*\("), "warp::path!() filter"),
                (jre!(r"\bwarp::(?:get|post|put|patch|delete)\s*\(\s*\)"), "warp::<verb>()"),
                (jre!(r"\.and_then\s*\("), ".and_then(handler)"),
                (jre!(r"\bwarp::filters::body::json\s*\("), "json body extractor"),
            ],
            content,
        )
    }
}
