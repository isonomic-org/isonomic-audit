// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-bun-serve.ts`.
// generated

use crate::prelude::*;

pub struct JsBunServe;

impl Matcher for JsBunServe {
    fn slug(&self) -> &str {
        "js-bun-serve"
    }

    fn description(&self) -> &str {
        "Bun.serve fetch handlers — entry-point surface (gated on bun)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["bun"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "Bun.serve({\n  fetch(req) { return new Response(\"hi\") }\n})",
            "Bun.serve({ port: 3000, async fetch(req) { return new Response() } })",
            "async fetch(req) { return new Response(\"ok\") }",
            "fetch(request, server) { return new Response() }",
            "const url = request.url",
            "const method = request.method",
            "const auth = request.headers.get(\"authorization\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        if jre!(r"node_modules").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "js-bun-serve",
            &[
                (jre!(r"\bBun\.serve\s*\(\s*\{"), "Bun.serve({ fetch(req) ... })"),
                (jre!(r"(?:async\s+)?fetch\s*\(\s*req(?:uest)?\s*[,)]"), "fetch(req) handler body"),
                (jre!(r"\brequest\.(?:url|headers|method)\b"), "request.* accessor"),
            ],
            content,
        )
    }
}
