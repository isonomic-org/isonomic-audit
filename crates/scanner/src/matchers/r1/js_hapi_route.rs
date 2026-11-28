// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-hapi-route.ts`.
// generated

use crate::prelude::*;

pub struct JsHapiRoute;

impl Matcher for JsHapiRoute {
    fn slug(&self) -> &str {
        "js-hapi-route"
    }

    fn description(&self) -> &str {
        "Hapi server.route configurations (gated on Hapi)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs,cjs}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["hapi"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "const server = Hapi.server({ port: 3000 });",
            "server.route({ method: \"GET\", path: \"/\", handler });",
            "server.route({\n  method: 'POST',\n  path: '/login',\n  handler,\n});",
            "server.route({ method: \"GET\", path: \"/x\", options: { auth: false } });",
            "options: { auth: 'jwt' }",
            "strategy: \"session\"",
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
            "js-hapi-route",
            &[
                (jre!(r"\bserver\.route\s*\(\s*\{"), "server.route({ method, path, handler })"),
                (jre!(r"Hapi\.server\s*\("), "Hapi.server() init"),
                (jre!(r"options:\s*\{\s*auth:"), "route auth option (verify scope)"),
                (jre!(r#"strategy\s*:\s*['"][^'"]+['"]"#), "auth strategy declaration"),
            ],
            content,
        )
    }
}
