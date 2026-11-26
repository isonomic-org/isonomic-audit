// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/go-buffalo-route.ts`.
// generated

use crate::prelude::*;

pub struct GoBuffaloRoute;

impl Matcher for GoBuffaloRoute {
    fn slug(&self) -> &str {
        "go-buffalo-route"
    }

    fn description(&self) -> &str {
        "Buffalo app routes and resources (gated on buffalo)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["buffalo"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "app := buffalo.New(buffalo.Options{})",
            "app.GET(\"/users\", UsersList)",
            "app.POST(\"/login\", AuthCreate)",
            "app.PUT(\"/items/{id}\", ItemsUpdate)",
            "app.PATCH(\"/profile\", ProfilePatch)",
            "app.DELETE(\"/items/{id}\", ItemsDestroy)",
            "app.Resource(\"/users\", &UsersResource{})",
            "id := c.Param(\"id\")",
            "req := c.Request()",
            "if err := c.Bind(&u); err != nil {}",
            "userID := c.Value(\"current_user_id\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "go-buffalo-route",
            &[
                (
                    jre!(r"\bapp\.(?:GET|POST|PUT|PATCH|DELETE)\s*\("),
                    "Buffalo app.<VERB> registration",
                ),
                (jre!(r"\bapp\.Resource\s*\("), "app.Resource() (CRUD)"),
                (jre!(r"\bbuffalo\.New\s*\("), "buffalo.New() init"),
                (jre!(r"\bc\.(?:Param|Request|Bind|Value)\b"), "buffalo.Context accessor"),
            ],
            content,
        )
    }
}
