// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/jvm-spring-controller.ts`.
// generated

use crate::prelude::*;

pub struct JvmSpringController;

impl Matcher for JvmSpringController {
    fn slug(&self) -> &str {
        "jvm-spring-controller"
    }

    fn description(&self) -> &str {
        "Spring controllers, mappings, and security config (gated on Spring)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{java,kt}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["spring"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "@RestController",
            "@Controller",
            "@GetMapping(\"/users\")",
            "@PostMapping(\"/login\")",
            "@PutMapping",
            "@PatchMapping(\"/items/{id}\")",
            "@DeleteMapping(\"/items/{id}\")",
            "@RequestMapping(value = \"/api\", method = RequestMethod.GET)",
            "@PreAuthorize(\"hasRole('ADMIN')\")",
            "http.authorizeRequests().antMatchers(\"/public/**\").permitAll();",
            ".antMatcher(\"/admin/**\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(test|tests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "jvm-spring-controller",
            &[
                (jre!(r"@(?:Rest)?Controller\b"), "@Controller / @RestController"),
                (jre!(r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b"), "@<Verb>Mapping"),
                (jre!(r"@PreAuthorize\s*\("), "@PreAuthorize SpEL expression"),
                (jre!(r"\.permitAll\s*\(\s*\)"), ".permitAll() — opens public access"),
                (jre!(r"\bantMatchers?\s*\("), "antMatcher(...) auth scope"),
            ],
            content,
        )
    }
}
