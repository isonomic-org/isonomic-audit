// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rs-axum-route.ts`.
// generated

use crate::prelude::*;

pub struct RsAxumRoute;

impl Matcher for RsAxumRoute {
    fn slug(&self) -> &str {
        "rs-axum-route"
    }

    fn description(&self) -> &str {
        "Axum router declarations (gated on Axum)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["axum"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "let app = Router::new();",
            "Router::new().route(\"/users\", get(list_users))",
            "app.route(\"/login\", post(login_handler))",
            ".route(\"/items/:id\", patch(update_item))",
            ".nest(\"/api\", api_router)",
            ".merge(admin_routes)",
            "async fn handler(Extension(user): Extension<CurrentUser>) {}",
            "async fn handler(State(pool): State<PgPool>) {}",
            "async fn handler(Path(id): Path<u32>) {}",
            "async fn handler(Query(params): Query<Filter>, Json(body): Json<CreateUserDto>) {}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|examples)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-axum-route",
            &[
                (jre!(r"\bRouter::new\s*\(\s*\)"), "Router::new() factory"),
                (
                    jre!(
                        r#"\.route\s*\(\s*"[^"]+"\s*,\s*(?:get|post|put|patch|delete|any|on)\s*\("#
                    ),
                    ".route('/path', get(handler))",
                ),
                (jre!(r#"\.nest\s*\(\s*"[^"]+""#), ".nest() subroute"),
                (jre!(r"\.merge\s*\("), ".merge() router composition"),
                (
                    jre!(r"\bExtension<[^>]+>|\bState<[^>]+>"),
                    "Extension/State extractor (auth identity)",
                ),
                (
                    jre!(r"Path<[^>]+>|Query<[^>]+>|Json<[^>]+>"),
                    "request extractor (untrusted input)",
                ),
            ],
            content,
        )
    }
}
