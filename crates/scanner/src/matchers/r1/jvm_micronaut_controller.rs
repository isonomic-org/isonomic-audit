// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/jvm-micronaut-controller.ts`.
// generated

use crate::prelude::*;

pub struct JvmMicronautController;

impl Matcher for JvmMicronautController {
    fn slug(&self) -> &str {
        "jvm-micronaut-controller"
    }

    fn description(&self) -> &str {
        "Micronaut controllers and route methods (gated on Micronaut)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{java,kt}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["micronaut"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "@Controller(\"/users\")",
            "@Controller ( \"/api/v1\" )",
            "@Get(\"/{id}\")",
            "@Post(\"/\")",
            "@Put(\"/{id}\")",
            "@Patch(\"/{id}\")",
            "@Delete(\"/{id}\")",
            "@Head(\"/health\")",
            "@Options(\"/items\")",
            "@Secured(\"ROLE_ADMIN\")",
            "@PermitAll",
            "public User getUser(Authentication authentication) {",
            "fun me(Authentication auth): UserDto {",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(test|tests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "jvm-micronaut-controller",
            &[
                (jre!(r"@Controller\s*\("), "@Controller(...) declaration"),
                (
                    jre!(r"@(?:Get|Post|Put|Patch|Delete|Head|Options)\s*\("),
                    "Micronaut HTTP method annotation",
                ),
                (jre!(r"@Secured\s*\("), "@Secured(...) auth annotation"),
                (jre!(r"@PermitAll\b"), "@PermitAll — public access"),
                (jre!(r"\bAuthentication\s+\w+"), "Authentication arg in handler"),
            ],
            content,
        )
    }
}
