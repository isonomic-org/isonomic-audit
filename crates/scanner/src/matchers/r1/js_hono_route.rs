// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-hono-route.ts`.
// generated

use crate::prelude::*;

pub struct JsHonoRoute;

impl Matcher for JsHonoRoute {
    fn slug(&self) -> &str {
        "js-hono-route"
    }

    fn description(&self) -> &str {
        "Hono route registrations — entry points (weak candidate, gated on Hono)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["hono"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "const app = new Hono();",
            "app.get(\"/users\", (c) => c.json({}))",
            "app.post('/login', async (c) => {})",
            "app.put(\"/items/:id\", handler);",
            "app.delete(\"/x\", handler)",
            "app.use(\"*\", authMiddleware);",
            "router.all('/health', h)",
            "c.req.query(\"page\")",
            "await c.req.json()",
            "c.req.param(\"id\")",
            "await c.req.formData();",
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
            "js-hono-route",
            &[
                (
                    jre!(
                        r"\b(?:app|router|hono)\.(?:get|post|put|patch|delete|options|all|use)\s*\("
                    ),
                    "Hono method/use registration",
                ),
                (jre!(r"new\s+Hono\s*\("), "new Hono() instantiation"),
                (
                    jre!(r"\bc\.req\.(?:query|param|json|formData|text|valid)\b"),
                    "Request data accessor",
                ),
            ],
            content,
        )
    }
}
