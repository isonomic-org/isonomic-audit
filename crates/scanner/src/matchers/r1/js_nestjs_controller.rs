// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nestjs-controller.ts`.
// generated

use crate::prelude::*;

pub struct JsNestjsController;

impl Matcher for JsNestjsController {
    fn slug(&self) -> &str {
        "js-nestjs-controller"
    }

    fn description(&self) -> &str {
        "NestJS controllers and route methods — entry-point surface (gated on @nestjs/*)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nestjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "@Controller(\"users\")\nexport class UsersController {}",
            "@Controller('/api')",
            "@Get(\":id\")\nfindOne() {}",
            "@Post('login')\nlogin() {}",
            "@Put(\"/x\")\nupdate() {}",
            "@Patch(':id') patch() {}",
            "@Delete(\"/y\")\nremove() {}",
            "@All(\"*\")\ncatchAll() {}",
            "@UseGuards(JwtGuard)",
            "@Public()\nopen() {}",
            "findOne(@Body() body: any) {}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        if jre!(r"node_modules").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "js-nestjs-controller",
            &[
                (jre!(r"@Controller\s*\("), "@Controller decorator"),
                (
                    jre!(r"@(?:Get|Post|Put|Patch|Delete|Options|Head|All)\s*\("),
                    "HTTP method decorator",
                ),
                (jre!(r"@UseGuards\s*\("), "@UseGuards (auth gate)"),
                (jre!(r"@Public\s*\(\s*\)"), "@Public() decorator (skips global auth)"),
                (jre!(r"@Body\s*\(\s*\)"), "@Body() (request body sink)"),
            ],
            content,
        )
    }
}
