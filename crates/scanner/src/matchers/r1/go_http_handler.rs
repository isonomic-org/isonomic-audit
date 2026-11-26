// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/go-http-handler.ts`.
// generated

use crate::prelude::*;

pub struct GoHttpHandler;

impl Matcher for GoHttpHandler {
    fn slug(&self) -> &str {
        "go-http-handler"
    }

    fn description(&self) -> &str {
        "Go HTTP handler functions — entry points for investigation (weak candidate)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["go"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "http.HandleFunc(\"/users\", usersHandler)",
            "http.Handle(\"/api/\", apiHandler)",
            "mux.HandleFunc(\"/login\", loginHandler)",
            "mux.Handle(\"/static/\", fs)",
            "r.GET(\"/users/:id\", getUser)",
            "router.POST(\"/items\", createItem)",
            "app.PUT(\"/users/:id\", updateUser)",
            "e.DELETE(\"/items/:id\", deleteItem)",
            "func usersHandler(w http.ResponseWriter, r *http.Request) {",
            "func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "go-http-handler",
            &[
                (jre!(r"http\.HandleFunc\s*\("), "http.HandleFunc registration"),
                (jre!(r"http\.Handle\s*\("), "http.Handle registration"),
                (jre!(r"mux\.Handle(Func)?\s*\("), "mux handler registration"),
                (jre!(r"\.GET\s*\(|\.POST\s*\(|\.PUT\s*\(|\.DELETE\s*\("), "HTTP method handler"),
                (
                    jre!(r"func\s+\w+\s*\(\s*w\s+http\.ResponseWriter.*r\s+\*http\.Request"),
                    "HTTP handler function signature",
                ),
                (jre!(r"ServeHTTP\s*\("), "ServeHTTP implementation"),
            ],
            content,
        )
    }
}
