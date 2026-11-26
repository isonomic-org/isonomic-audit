// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rb-grape-endpoint.ts`.
// generated

use crate::prelude::*;

pub struct RbGrapeEndpoint;

impl Matcher for RbGrapeEndpoint {
    fn slug(&self) -> &str {
        "rb-grape-endpoint"
    }

    fn description(&self) -> &str {
        "Grape API endpoints (gated on Grape)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rb"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["grape"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "get :status do",
            "post :create do",
            "put :update do",
            "patch :rename do",
            "delete :destroy do",
            "resource :users do",
            "before do",
            "  user = User.find(declared(params)[:id])",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:test|spec)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rb-grape-endpoint",
            &[
                (jre!(r"^\s*(?:get|post|put|patch|delete)\s+:\w+", "m"), "Grape <verb> :name do"),
                (jre!(r"^\s*resource\s+:\w+", "m"), "resource :name do block"),
                (jre!(r"^\s*before\s+do\b", "m"), "before do — auth filter"),
                (
                    jre!(r"\bdeclared\s*\(\s*params\s*\)"),
                    "declared(params) — strong-params equivalent",
                ),
            ],
            content,
        )
    }
}
