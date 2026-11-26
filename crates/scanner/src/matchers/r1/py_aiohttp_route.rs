// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-aiohttp-route.ts`.
// generated

use crate::prelude::*;

pub struct PyAiohttpRoute;

impl Matcher for PyAiohttpRoute {
    fn slug(&self) -> &str {
        "py-aiohttp-route"
    }

    fn description(&self) -> &str {
        "aiohttp route registrations (gated on aiohttp)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["aiohttp"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "app.router.add_get(\"/users\", handler)",
            "app.router.add_post(\"/login\", login_handler)",
            "app.router.add_put(\"/items/{id}\", update_item)",
            "app.router.add_route(\"GET\", \"/x\", handle)",
            "@routes.get(\"/health\")",
            "@routes.post('/submit')",
            "   @routes.view(\"/items\")",
            "app = web.Application(middlewares=[auth_middleware])",
            "data = await request.json()",
            "q = request.query.get(\"q\")",
            "pk = request.match_info[\"id\"]",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?|migrations)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-aiohttp-route",
            &[
                (
                    jre!(r"\bapp\.router\.add_(?:get|post|put|patch|delete|route)\s*\("),
                    "app.router.add_*",
                ),
                (
                    jre!(r"^\s*@routes\.(?:get|post|put|patch|delete|view)\s*\(", "m"),
                    "@routes.* decorator",
                ),
                (jre!(r"\bweb\.Application\s*\("), "web.Application() init"),
                (jre!(r"\brequest\.(?:query|match_info|json|post|read)\b"), "request accessor"),
            ],
            content,
        )
    }
}
