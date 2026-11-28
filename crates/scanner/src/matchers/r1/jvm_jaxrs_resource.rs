// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/jvm-jaxrs-resource.ts`.
// generated

use crate::prelude::*;

pub struct JvmJaxrsResource;

impl Matcher for JvmJaxrsResource {
    fn slug(&self) -> &str {
        "jvm-jaxrs-resource"
    }

    fn description(&self) -> &str {
        "JAX-RS resources (Jersey, RESTEasy, Quarkus) — entry-point surface (gated on JAX-RS)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{java,kt}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["jaxrs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "@Path(\"/users\")",
            "@Path ( \"/api/v1/items\" )",
            "@GET",
            "@POST",
            "@PUT",
            "@PATCH",
            "@DELETE",
            "@HEAD",
            "@OPTIONS",
            "@RolesAllowed(\"admin\")",
            "@PermitAll",
            "public User getUser(@PathParam(\"id\") String id) {",
            "void search(@QueryParam(\"q\") String q) {",
            "void custom(@HeaderParam(\"X-Auth\") String token) {",
            "void submit(@FormParam(\"name\") String name) {",
            "void session(@CookieParam(\"sid\") String sid) {",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(test|tests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "jvm-jaxrs-resource",
            &[
                (jre!(r#"@Path\s*\(\s*"[^"]+"\s*\)"#), "@Path declaration"),
                (
                    jre!(r"@(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"),
                    "JAX-RS method annotation",
                ),
                (jre!(r"@RolesAllowed\s*\("), "@RolesAllowed auth gate"),
                (jre!(r"@PermitAll\b"), "@PermitAll opens public access"),
                (
                    jre!(r"@(?:Path|Query|Header|Form|Cookie)Param\s*\("),
                    "param extractor (untrusted)",
                ),
            ],
            content,
        )
    }
}
