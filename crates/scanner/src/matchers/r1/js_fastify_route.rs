// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-fastify-route.ts`.
// generated

use crate::prelude::*;

pub struct JsFastifyRoute;

impl Matcher for JsFastifyRoute {
    fn slug(&self) -> &str {
        "js-fastify-route"
    }

    fn description(&self) -> &str {
        "Fastify route registrations — entry points (weak candidate, gated on Fastify)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs,cjs}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["fastify"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "fastify.get(\"/\", async () => \"ok\");",
            "fastify.post('/users', handler)",
            "app.put(\"/items/:id\", async (req, reply) => {});",
            "instance.register(authPlugin);",
            "server.route({ method: \"POST\", url: \"/x\", handler })",
            "app.route({ method: 'GET', url: '/y', handler });",
            "fastify.addHook(\"preHandler\", async (request, reply) => {});",
            "app.addHook('onRequest', authHook)",
            "instance.addHook(\"preValidation\", validate);",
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
            "js-fastify-route",
            &[
                (
                    jre!(
                        r"\b(?:fastify|instance|app|server)\.(?:get|post|put|patch|delete|head|options|route|register)\s*\("
                    ),
                    "fastify method/route/register call",
                ),
                (
                    jre!(r"\.route\s*\(\s*\{[\s\S]*?method\s*:"),
                    "fastify .route({ method, ... }) form",
                ),
                (
                    jre!(r#"addHook\s*\(\s*['"](?:onRequest|preHandler|preValidation)['"]"#),
                    "auth-relevant lifecycle hook",
                ),
            ],
            content,
        )
    }
}
