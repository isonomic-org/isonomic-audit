// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rs-tide-route.ts`.
// generated

use crate::prelude::*;

pub struct RsTideRoute;

impl Matcher for RsTideRoute {
    fn slug(&self) -> &str {
        "rs-tide-route"
    }

    fn description(&self) -> &str {
        "Tide route handlers (gated on Tide)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["tide"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "app.at(\"/users\").get(list_users);",
            "app.at(\"/login\").post(handle_login);",
            "app.at(\"/items/:id\").put(update_item);",
            "app.at(\"/items/:id\").delete(remove_item);",
            "app.at(\"/all\").all(any_handler);",
            "let mut app = tide::new();",
            "impl Middleware<State> for AuthGuard {",
            "use tide::Middleware;",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|examples)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-tide-route",
            &[
                (
                    jre!(
                        r#"\bapp\.at\s*\(\s*"[^"]+"\s*\)\.(?:get|post|put|patch|delete|all)\s*\("#
                    ),
                    "app.at('/path').<verb>(handler)",
                ),
                (jre!(r"\btide::new\s*\(\s*\)"), "tide::new() factory"),
                (jre!(r"\bMiddleware\b"), "Middleware trait — auth wiring"),
            ],
            content,
        )
    }
}
