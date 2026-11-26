// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/env-var-as-bool.ts`.
// generated

use crate::prelude::*;

pub struct EnvVarAsBool;

impl Matcher for EnvVarAsBool {
    fn slug(&self) -> &str {
        "env-var-as-bool"
    }

    fn description(&self) -> &str {
        "Security env vars checked with truthy/falsy — 'false' string is truthy in JS"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "if (process.env.DISABLE_AUTH) skipAuth();",
            "if (!process.env.SKIP_AUTH_CHECK) doAuth();",
            "if (process.env.BYPASS_AUTH) return next();",
            "if (process.env.NO_AUTH) return next();",
            "if (process.env.DISABLE_VERIFY) bypassed = true;",
            "if (!process.env.SKIP_VALIDATE) validate();",
            "if (process.env.BYPASS_CHECK) doStuff();",
            "if (process.env.ENABLE_AUTH) attachAuth();",
            "if (process.env.REQUIRE_AUTH) doAuth();",
            "const token = process.env.MY_SECRET;",
            "auth(process.env.API_TOKEN);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "env-var-as-bool",
            &[
                (
                    jre!(
                        r"if\s*\(\s*!?\s*process\.env\.\w*(DISABLE|SKIP|BYPASS|NO_)\w{0,40}AUTH",
                        "i"
                    ),
                    "Security disable flag checked as truthy",
                ),
                (
                    jre!(
                        r"if\s*\(\s*!?\s*process\.env\.\w*(DISABLE|SKIP|BYPASS|NO_)\w{0,40}(VERIFY|CHECK|VALIDATE)",
                        "i"
                    ),
                    "Verification disable flag checked as truthy",
                ),
                (
                    jre!(r"if\s*\(\s*process\.env\.\w*(ENABLE|REQUIRE)\w{0,40}AUTH\b", "i"),
                    "Auth enable flag — falsy when unset",
                ),
                (
                    jre!(r"process\.env\.\w*(SECRET|TOKEN|KEY)\w*\s*[^!=?|&]"),
                    "Secret env var used as boolean",
                ),
            ],
            content,
        )
    }
}
