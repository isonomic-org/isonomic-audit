// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/public-endpoint.ts`.
// generated

use crate::prelude::*;

pub struct PublicEndpoint;

impl Matcher for PublicEndpoint {
    fn slug(&self) -> &str {
        "public-endpoint"
    }

    fn description(&self) -> &str {
        "Endpoints with __PUBLIC__ auth strategy or no authentication — high-value investigation targets"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/apps/**/route.ts",
            "**/apps/**/route.*.ts",
            "**/services/**/endpoints/**/*.ts",
            "**/services/**/src/index.ts",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "{ authStrategy: \"__PUBLIC__\" }",
            "authStrategy: '__PUBLIC__',",
            "{ authStrategy: \"static\" }",
            "authStrategy: 'static',",
            "{ authStrategy: \"none\" }",
            "authStrategy: 'none',",
        ]
    }

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        regex_matcher(
            "public-endpoint",
            &[
                (jre!(r#"authStrategy:\s*['"]__PUBLIC__['"]"#), "__PUBLIC__ auth strategy"),
                (jre!(r#"authStrategy:\s*['"]static['"]"#), "static auth strategy (header-based)"),
                (jre!(r#"authStrategy:\s*['"]none['"]"#), "no auth strategy"),
            ],
            content,
        )
    }
}
