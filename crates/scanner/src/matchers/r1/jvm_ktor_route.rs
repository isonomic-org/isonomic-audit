// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/jvm-ktor-route.ts`.
// generated

use crate::prelude::*;

pub struct JvmKtorRoute;

impl Matcher for JvmKtorRoute {
    fn slug(&self) -> &str {
        "jvm-ktor-route"
    }

    fn description(&self) -> &str {
        "Ktor routing DSL (gated on Ktor)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.kt"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["ktor"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "routing {",
            "routing { get(\"/\") { call.respondText(\"hi\") } }",
            "get(\"/users\") {",
            "post(\"/login\") {",
            "put(\"/items/{id}\") {",
            "patch(\"/items/{id}\") {",
            "delete(\"/items/{id}\") {",
            "authenticate(\"jwt\") {",
            "authenticate(\"auth-session\") { get(\"/me\") { ... } }",
            "val body = call.receive<UserDto>()",
            "val multipart = call.receive<Multipart>()",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(test|tests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "jvm-ktor-route",
            &[
                (jre!(r"\brouting\s*\{"), "routing { ... } block"),
                (
                    jre!(r#"\b(?:get|post|put|patch|delete)\s*\(\s*"[^"]+"\s*\)\s*\{"#),
                    "<verb>('/path') { ... }",
                ),
                (
                    jre!(r#"\bauthenticate\s*\(\s*"[^"]+"\s*\)\s*\{"#),
                    "authenticate('jwt') { ... } scope",
                ),
                (jre!(r"\bcall\.receive\b"), "call.receive (untrusted body)"),
            ],
            content,
        )
    }
}
