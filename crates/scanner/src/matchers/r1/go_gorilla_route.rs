// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/go-gorilla-route.ts`.
// generated

use crate::prelude::*;

pub struct GoGorillaRoute;

impl Matcher for GoGorillaRoute {
    fn slug(&self) -> &str {
        "go-gorilla-route"
    }

    fn description(&self) -> &str {
        "Gorilla mux router registrations (gated on gorilla)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["gorilla"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "r := mux.NewRouter()",
            "r.HandleFunc(\"/users\", listUsers)",
            "router.HandleFunc(\"/login\", login).Methods(\"POST\")",
            "s.HandleFunc(\"/items/{id}\", updateItem).Methods(\"PUT\")",
            "r.HandleFunc(\"/items/{id}\", patchItem).Methods(\"PATCH\")",
            "r.HandleFunc(\"/items/{id}\", deleteItem).Methods(\"DELETE\")",
            "api := r.PathPrefix(\"/api\").Subrouter()",
            "vars := mux.Vars(r)",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "go-gorilla-route",
            &[
                (jre!(r"\bmux\.NewRouter\s*\(\s*\)"), "mux.NewRouter() init"),
                (jre!(r#"\.HandleFunc\s*\(\s*"[^"]+"\s*,"#), "router.HandleFunc('/path', handler)"),
                (jre!(r#"\.Methods\s*\(\s*"(?:GET|POST|PUT|PATCH|DELETE)""#), ".Methods('VERB')"),
                (jre!(r"\.PathPrefix\s*\("), ".PathPrefix() subroute scope"),
                (jre!(r"\bmux\.Vars\s*\(\s*r\s*\)"), "mux.Vars(r) (untrusted input)"),
            ],
            content,
        )
    }
}
