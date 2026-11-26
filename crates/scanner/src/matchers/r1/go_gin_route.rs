// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/go-gin-route.ts`.
// generated

use crate::prelude::*;

pub struct GoGinRoute;

impl Matcher for GoGinRoute {
    fn slug(&self) -> &str {
        "go-gin-route"
    }

    fn description(&self) -> &str {
        "Gin route registrations and group middleware (gated on Gin)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["gin"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "r := gin.Default()",
            "engine := gin.New()",
            "r.GET(\"/users\", listUsers)",
            "router.POST(\"/login\", loginHandler)",
            "api.PUT(\"/items/:id\", updateItem)",
            "v1.PATCH(\"/profile\", patchProfile)",
            "engine.DELETE(\"/sessions/:id\", logout)",
            "r.Any(\"/proxy\", proxyHandler)",
            "r.Handle(\"OPTIONS\", \"/cors\", corsHandler)",
            "admin := r.Group(\"/admin\")",
            "id := c.Query(\"id\")",
            "name := c.Param(\"name\")",
            "email := c.PostForm(\"email\")",
            "auth := c.GetHeader(\"Authorization\")",
            "if err := c.ShouldBindJSON(&body); err != nil {}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "go-gin-route",
            &[
                (
                    jre!(
                        r"\b(?:r|router|engine|api|v\d+)\.(?:GET|POST|PUT|PATCH|DELETE|Any|Handle)\s*\("
                    ),
                    "Gin method registration",
                ),
                (jre!(r"\.Group\s*\("), "Gin .Group (middleware scope)"),
                (jre!(r"gin\.Default\s*\(\s*\)|gin\.New\s*\(\s*\)"), "Gin engine init"),
                (
                    jre!(r"\bc\.(?:Query|Param|PostForm|GetHeader|ShouldBind\w*)\b"),
                    "Request data accessor (untrusted input)",
                ),
            ],
            content,
        )
    }
}
