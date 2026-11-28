// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nuxt-route.ts`.
// generated

use crate::prelude::*;

pub struct JsNuxtRoute;

impl Matcher for JsNuxtRoute {
    fn slug(&self) -> &str {
        "js-nuxt-route"
    }

    fn description(&self) -> &str {
        "Nuxt server routes / event handlers (gated on Nuxt)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/server/api/**/*.{ts,js}", "**/server/routes/**/*.{ts,js}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nuxt"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export default defineEventHandler(async (event) => {})",
            "export default eventHandler((event) => ({ ok: true }))",
            "const id = getRouterParam(event, \"id\")",
            "const params = getRouterParams(event)",
            "const q = getQuery(event)",
            "const body = await readBody(event)",
            "throw createError({ statusCode: 401, message: \"nope\" })",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "js-nuxt-route",
            &[
                (
                    jre!(r"\bdefineEventHandler\s*\("),
                    "defineEventHandler — Nuxt server entry point",
                ),
                (jre!(r"\beventHandler\s*\("), "h3 eventHandler factory"),
                (
                    jre!(r"\bgetRouterParam(?:s)?\s*\(|\bgetQuery\s*\(|\breadBody\s*\("),
                    "h3 request accessor (untrusted input)",
                ),
                (jre!(r"\bcreateError\s*\("), "createError() throw site"),
            ],
            content,
        )
    }
}
