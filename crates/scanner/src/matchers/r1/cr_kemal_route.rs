// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/cr-kemal-route.ts`.
// generated

use crate::prelude::*;

pub struct CrKemalRoute;

impl Matcher for CrKemalRoute {
    fn slug(&self) -> &str {
        "cr-kemal-route"
    }

    fn description(&self) -> &str {
        "Crystal Kemal route handlers (gated on kemal)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.cr"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["kemal"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "get \"/\" do\n  \"Hello World!\"\nend",
            "post \"/users\" do |env|\n  env.params.json[\"name\"]\nend",
            "put \"/users/:id\" do |env|\nend",
            "patch \"/users/:id\" do |env|\nend",
            "delete \"/users/:id\" do\nend",
            "options \"/users\" do\nend",
            "ws \"/chat\" do |socket|\nend",
            "before_all do |env|\n  env.response.content_type = \"application/json\"\nend",
            "before_get do |env|\n  env.response.content_type = \"application/json\"\nend",
            "before_post do |env|\nend",
            "before_put do\nend",
            "before_delete do\nend",
            "name = env.params.url[\"name\"]",
            "q = env.params.query[\"q\"]",
            "body = env.params.json[\"body\"]",
            "file = env.params.files[\"upload\"]",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(spec|test)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "cr-kemal-route",
            &[
                (
                    jre!(r#"^\s*(?:get|post|put|patch|delete|options|ws)\s+"[^"]+"\s+do\b"#, "m"),
                    "Kemal <verb> '/path' do",
                ),
                (
                    jre!(r"^\s*before_(?:all|get|post|put|delete)\s+do\b", "m"),
                    "before_* do — auth filter",
                ),
                (jre!(r"\benv\.params\.(?:url|query|json|body|files)\b"), "env.params accessor"),
            ],
            content,
        )
    }
}
