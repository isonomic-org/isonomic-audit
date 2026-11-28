// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/go-chi-route.ts`.
// generated

use crate::prelude::*;

pub struct GoChiRoute;

impl Matcher for GoChiRoute {
    fn slug(&self) -> &str {
        "go-chi-route"
    }

    fn description(&self) -> &str {
        "Chi router registrations and route groups (gated on Chi)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["chi"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "r := chi.NewRouter()",
            "r.Get(\"/users\", listUsers)",
            "router.Post(\"/login\", login)",
            "api.Put(\"/items/{id}\", update)",
            "r.Patch(\"/profile\", patch)",
            "r.Delete(\"/items/{id}\", deleteItem)",
            "r.Method(\"OPTIONS\", \"/cors\", corsHandler)",
            "r.Handle(\"/static/*\", fileServer)",
            "r.HandleFunc(\"/health\", healthHandler)",
            "r.Route(\"/admin\", func(r chi.Router) {})",
            "r.Group(func(r chi.Router) {})",
            "r.Mount(\"/api\", apiRouter())",
            "id := chi.URLParam(r, \"id\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "go-chi-route",
            &[
                (
                    jre!(
                        r"\b(?:r|router|api)\.(?:Get|Post|Put|Patch|Delete|Method|Handle|HandleFunc)\s*\("
                    ),
                    "Chi method registration",
                ),
                (jre!(r"\bchi\.NewRouter\s*\(\s*\)"), "chi.NewRouter() init"),
                (jre!(r"\.Route\s*\("), "Chi .Route (subroute scope)"),
                (jre!(r"\.Group\s*\("), "Chi .Group (middleware scope)"),
                (jre!(r"\.Mount\s*\("), "Chi .Mount (subrouter — middleware inheritance gotcha)"),
                (jre!(r"\bchi\.URLParam\s*\("), "chi.URLParam (untrusted input)"),
            ],
            content,
        )
    }
}
