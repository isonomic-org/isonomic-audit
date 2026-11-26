// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rs-actix-route.ts`.
// generated

use crate::prelude::*;

pub struct RsActixRoute;

impl Matcher for RsActixRoute {
    fn slug(&self) -> &str {
        "rs-actix-route"
    }

    fn description(&self) -> &str {
        "Actix-web route attributes and service registrations (gated on Actix)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["actix"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "#[get(\"/users/{id}\")]",
            "#[post(\"/login\")]",
            "#[ delete ( \"/items/{id}\" ) ]",
            "let app = App::new();",
            "App::new().service(index)",
            "cfg.service(index);",
            "web::scope(\"/api/v1\")",
            "async fn handler(path: web::Path<u32>) -> impl Responder {}",
            "async fn create(payload: web::Json<UserDto>) {}",
            "data: web::Data<AppState>",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|examples)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-actix-route",
            &[
                (
                    jre!(r#"#\[\s*(?:get|post|put|patch|delete|head|options)\s*\(\s*"[^"]+"\s*\)"#),
                    "Actix route attribute",
                ),
                (jre!(r"App::new\s*\(\s*\)"), "App::new() factory"),
                (jre!(r"\.service\s*\("), ".service(...) registration"),
                (jre!(r"\bweb::scope\s*\("), "web::scope() group"),
                (jre!(r"web::(?:Path|Query|Json|Form|Data)<[^>]+>"), "extractor (untrusted input)"),
            ],
            content,
        )
    }
}
