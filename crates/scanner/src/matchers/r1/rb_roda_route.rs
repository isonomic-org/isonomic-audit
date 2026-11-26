// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rb-roda-route.ts`.
// generated

use crate::prelude::*;

pub struct RbRodaRoute;

impl Matcher for RbRodaRoute {
    fn slug(&self) -> &str {
        "rb-roda-route"
    }

    fn description(&self) -> &str {
        "Roda route trees (gated on Roda)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rb"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["roda"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "class App < Roda",
            "class Api < Roda",
            "  r.get \"users\" do",
            "  r.post \"login\" do",
            "  r.put \"items\", Integer do |id|",
            "  r.patch \"profile\" do",
            "  r.delete \"sessions\" do",
            "  r.on \"api\" do",
            "  r.is \"healthz\" do",
            "  r.root do",
            "plugin :render",
            "plugin :json_parser",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:test|spec)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rb-roda-route",
            &[
                (jre!(r"^class\s+\w+\s*<\s*Roda\b", "m"), "class < Roda app"),
                (
                    jre!(r"\br\.(?:get|post|put|patch|delete|on|is|root)\b"),
                    "r.<verb>/r.on/r.is route node",
                ),
                (jre!(r"\bplugin\s+:[\w_]+"), "Roda plugin (auth/security/render)"),
            ],
            content,
        )
    }
}
