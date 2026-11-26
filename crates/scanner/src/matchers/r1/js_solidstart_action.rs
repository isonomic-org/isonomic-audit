// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-solidstart-action.ts`.
// generated

use crate::prelude::*;

pub struct JsSolidstartAction;

impl Matcher for JsSolidstartAction {
    fn slug(&self) -> &str {
        "js-solidstart-action"
    }

    fn description(&self) -> &str {
        "SolidStart server actions and cached server functions (gated on SolidStart)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["solidstart"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export const updateUser = action(async (form: FormData) => {})",
            "const getUsers = cache(async (id: string) => {}, \"users\")",
            "const search = query(async (q: string) => {}, \"search\")",
            "return\"use server\";",
            "x'use server';",
            "const create = action$(async (data) => { return data })",
            "const me = server$(async () => ({ id: 1 }))",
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
            "js-solidstart-action",
            &[
                (jre!(r"\b(?:action|cache|query)\s*\(\s*async\s*\("), "action/cache/query factory"),
                (
                    jre!(r#"\b['"]use server['"]\s*;?"#),
                    "'use server' directive (publicly callable)",
                ),
                (jre!(r"\baction\$\s*\(|\bserver\$\s*\("), "action$ / server$ helper"),
            ],
            content,
        )
    }
}
