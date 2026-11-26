// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rs-poem-route.ts`.
// generated

use crate::prelude::*;

pub struct RsPoemRoute;

impl Matcher for RsPoemRoute {
    fn slug(&self) -> &str {
        "rs-poem-route"
    }

    fn description(&self) -> &str {
        "Poem route handlers (gated on Poem)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["poem"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "let app = Route::new().at(\"/hello\", get(hello));",
            "Route::new().at(\"/users/:id\", get(show_user).post(update_user))",
            "Route::new().at(\"/login\", post(login_handler))",
            "#[handler]",
            "#[ handler ]",
            "let route = get(index);",
            "Route::new().at(\"/items\", post(create_item).delete(delete_item))",
            "let r = patch(handler);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|examples)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-poem-route",
            &[
                (
                    jre!(r#"\bRoute::new\s*\(\s*\)\.at\s*\(\s*"[^"]+"\s*,"#),
                    "Route::new().at('/path', ...)",
                ),
                (jre!(r"#\[\s*handler\s*\]"), "#[handler] attribute"),
                (
                    jre!(r"\bget\s*\(|post\s*\(|put\s*\(|patch\s*\(|delete\s*\("),
                    "handler verb wrapper",
                ),
            ],
            content,
        )
    }
}
