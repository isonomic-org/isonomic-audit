// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rb-sinatra-route.ts`.
// generated

use crate::prelude::*;

pub struct RbSinatraRoute;

impl Matcher for RbSinatraRoute {
    fn slug(&self) -> &str {
        "rb-sinatra-route"
    }

    fn description(&self) -> &str {
        "Sinatra route blocks (gated on Sinatra)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rb"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["sinatra"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "get '/users' do",
            "post \"/login\" do",
            "put '/items/:id' do",
            "patch \"/profile\" do",
            "delete '/sessions/:id' do",
            "options \"/api\" do",
            "head '/healthz' do",
            "before do",
            "  halt 401, 'unauthorized'",
            "name = params[:name]",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:test|spec)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rb-sinatra-route",
            &[
                (
                    jre!(
                        r#"^\s*(?:get|post|put|patch|delete|options|head)\s+['"][^'"]+['"]\s+do\b"#,
                        "m"
                    ),
                    "Sinatra <verb> '/path' do ... end",
                ),
                (jre!(r"^\s*before\s+do\b", "m"), "before do — auth filter"),
                (jre!(r"^\s*halt\s+\d+", "m"), "halt — auth response"),
                (jre!(r"\bparams\["), "params[:x] (untrusted input)"),
            ],
            content,
        )
    }
}
