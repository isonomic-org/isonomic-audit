// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/spread-operator-injection.ts`.
// generated

use crate::prelude::*;

pub struct SpreadOperatorInjection;

impl Matcher for SpreadOperatorInjection {
    fn slug(&self) -> &str {
        "spread-operator-injection"
    }

    fn description(&self) -> &str {
        "Object spread of user input into payloads — prototype pollution or key injection risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const payload = { ...req.body, createdAt: new Date() };",
            "await db.user.create({ data: { ...request.body } });",
            "const merged = { ...parsed.body };",
            "return { ...parsed.query, page: 1 };",
            "const next = { ...searchParams };",
            "function build(params) { return { ...params, role: \"user\" }; }",
            "const out = { ...query };",
            "Object.assign({}, req, { id: 1 })",
            "Object.assign({ }, body, { extra: true })",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "spread-operator-injection",
            &[
                (jre!(r"\.\.\.(req\.body|request\.body)"), "Spread of req.body"),
                (jre!(r"\.\.\.(parsed\.body|parsed\.query)"), "Spread of parsed input"),
                (jre!(r"\.\.\.searchParams"), "Spread of searchParams"),
                (jre!(r"\.\.\.(params|query)\b"), "Spread of params/query"),
                (
                    jre!(r"Object\.assign\s*\(\s*\{?\s*\}\s*,\s*(req|body|params|query)"),
                    "Object.assign from user input",
                ),
            ],
            content,
        )
    }
}
