// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rb-hanami-action.ts`.
// generated

use crate::prelude::*;

pub struct RbHanamiAction;

impl Matcher for RbHanamiAction {
    fn slug(&self) -> &str {
        "rb-hanami-action"
    }

    fn description(&self) -> &str {
        "Hanami action classes (gated on Hanami)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/app/actions/**/*.rb", "**/actions/**/*.rb"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["hanami"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "class Show < Hanami::Action",
            "class Create < App::Action",
            "  def handle(request, response)",
            "  def handle( request , response )",
            "  include Deps[\"repositories.user_repo\"]",
            "  include Deps['services.mailer']",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:test|spec)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rb-hanami-action",
            &[
                (
                    jre!(r"^class\s+\w+\s*<\s*(?:Hanami::Action|App::Action)\b", "m"),
                    "Hanami action subclass",
                ),
                (
                    jre!(r"^\s*def\s+handle\s*\(\s*request\s*,\s*response\s*\)", "m"),
                    "handle(request, response) entry",
                ),
                (jre!(r#"^\s*include\s+Deps\[\s*['"][^'"]+['"]\s*\]"#, "m"), "Deps[] DI accessor"),
            ],
            content,
        )
    }
}
