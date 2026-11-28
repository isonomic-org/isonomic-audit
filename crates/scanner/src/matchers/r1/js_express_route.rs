// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-express-route.ts`.
// generated

use crate::prelude::*;

pub struct JsExpressRoute;

impl Matcher for JsExpressRoute {
    fn slug(&self) -> &str {
        "js-express-route"
    }

    fn description(&self) -> &str {
        "Express.js route registrations — entry points (weak candidate, gated on Express)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs,cjs,tsx}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["express"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "app.get(\"/users\", (req, res) => res.json({}));",
            "app.post('/login', async (req, res, next) => {})",
            "app.put(\"/items/:id\", handler);",
            "app.delete(\"/x\", handler)",
            "app.all(\"*\", catchAll)",
            "router.use(authMiddleware);",
            "router.get(\"/health\", (req, res) => res.send(\"ok\"))",
            "const r = express.Router();",
            "function handle(req, res, next) { res.send(\"\"); }",
            "const h = ( req , res , next ) => res.end();",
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
            "js-express-route",
            &[
                (
                    jre!(r"\b(?:app|router)\.(?:get|post|put|patch|delete|all|use)\s*\("),
                    "app/router method registration",
                ),
                (jre!(r"express\.Router\s*\("), "express.Router() factory"),
                (
                    jre!(r"\(\s*req\s*,\s*res(?:\s*,\s*next)?\s*\)\s*=>"),
                    "(req, res) handler signature",
                ),
                (
                    jre!(r"function\s+\w+\s*\(\s*req\s*,\s*res(?:\s*,\s*next)?\s*\)"),
                    "function (req, res) handler",
                ),
            ],
            content,
        )
    }
}
