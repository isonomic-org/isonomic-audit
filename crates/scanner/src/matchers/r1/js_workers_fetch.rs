// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-workers-fetch.ts`.
// generated

use crate::prelude::*;

pub struct JsWorkersFetch;

impl Matcher for JsWorkersFetch {
    fn slug(&self) -> &str {
        "js-workers-fetch"
    }

    fn description(&self) -> &str {
        "Cloudflare Workers / edge runtime default-export fetch handler (gated on workers)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["workers"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export default { async fetch(req, env, ctx) { return new Response(\"ok\") } }",
            "export default { fetch(request, env, ctx) { return new Response() } }",
            "addEventListener('fetch', (event) => { event.respondWith(handle(event.request)) })",
            "addEventListener(\"fetch\", e => e.respondWith(handler(e.request)))",
            "const value = await env.MY_KV.get(\"key\")",
            "const obj = env.R2_BUCKET",
            "const secret = env.API_TOKEN",
            "const cache = caches.default",
            "const c = await caches.open(\"v1\")",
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
            "js-workers-fetch",
            &[
                (
                    jre!(r"export\s+default\s*\{\s*(?:async\s+)?fetch\s*\("),
                    "Workers default export { fetch(req, env, ctx) }",
                ),
                (
                    jre!(r#"addEventListener\s*\(\s*['"]fetch['"]"#),
                    "addEventListener('fetch', ...) — service worker",
                ),
                (jre!(r"\benv\.[A-Z][A-Z0-9_]+"), "env.* binding access (KV, R2, secrets)"),
                (
                    jre!(r"\bcaches\.default\b|\bcaches\.open\s*\("),
                    "Workers cache API — review key composition",
                ),
            ],
            content,
        )
    }
}
