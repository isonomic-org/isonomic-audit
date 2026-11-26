// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rs-rocket-route.ts`.
// generated

use crate::prelude::*;

pub struct RsRocketRoute;

impl Matcher for RsRocketRoute {
    fn slug(&self) -> &str {
        "rs-rocket-route"
    }

    fn description(&self) -> &str {
        "Rocket route attributes and mount! macro (gated on Rocket)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["rocket"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "#[get(\"/world\")]",
            "#[post(\"/login\")]",
            "#[ put ( \"/items/<id>\" ) ]",
            "#[delete(\"/users/<id>\")]",
            "rocket::routes![index, login, logout]",
            "rocket.mount(\"/api\", routes![hello])",
            "fn create(form: Form<NewUser>) -> Status {}",
            "fn show(id: u32, query: Query<Filter>) -> Json<User> {}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|examples)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-rocket-route",
            &[
                (
                    jre!(r#"#\[\s*(?:get|post|put|patch|delete|head|options)\s*\(\s*"[^"]+"\s*\)"#),
                    "Rocket route attribute",
                ),
                (jre!(r"\brocket::routes!\s*\["), "routes![...] macro"),
                (jre!(r#"\.mount\s*\(\s*"[^"]+""#), ".mount() registration"),
                (jre!(r"Json<[^>]+>|Form<[^>]+>|Query<[^>]+>"), "guard / extractor (untrusted)"),
            ],
            content,
        )
    }
}
