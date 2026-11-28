// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-deno-route.ts`.
// generated

use crate::prelude::*;

pub struct JsDenoRoute;

impl Matcher for JsDenoRoute {
    fn slug(&self) -> &str {
        "js-deno-route"
    }

    fn description(&self) -> &str {
        "Deno HTTP server / Oak router handlers (gated on deno)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["deno"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "Deno.serve((req) => new Response(\"hi\"))",
            "Deno.serve({ port: 8000 }, handler)",
            "router.get(\"/users\", (ctx) => {})",
            "router.post('/api/users', createUser)",
            "router.use(authMiddleware)",
            "router.delete(\"/u/:id\", removeUser)",
            "import { Application, Router } from \"https://deno.land/x/oak/mod.ts\";",
            "const url = ctx.request.url;",
            "const body = await ctx.request.body().value",
            "const auth = ctx.request.headers.get(\"Authorization\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "js-deno-route",
            &[
                (jre!(r"\bDeno\.serve\s*\("), "Deno.serve() entry point"),
                (
                    jre!(r"\brouter\.(?:get|post|put|patch|delete|all|use)\s*\("),
                    "Oak router method",
                ),
                (
                    jre!(
                        r#"import\s*\{[^}]*\bApplication\b[^}]*\}\s*from\s*['"]https?:\/\/deno\.land\/x\/oak"#
                    ),
                    "Oak Application import",
                ),
                (jre!(r"\bctx\.request\.(?:url|body|headers)\b"), "Oak ctx.request accessor"),
            ],
            content,
        )
    }
}
