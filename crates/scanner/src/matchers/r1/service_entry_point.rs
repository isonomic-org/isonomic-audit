// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/service-entry-point.ts`.

use crate::prelude::*;

pub struct ServiceEntryPoint;

impl Matcher for ServiceEntryPoint {
    fn slug(&self) -> &str {
        "service-entry-point"
    }

    fn description(&self) -> &str {
        "Lambda handlers, event consumers, cron jobs, and API endpoints in services (weak candidate)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/services/**/src/index.ts",
            "**/services/**/src/event-consumer.ts",
            "**/services/**/src/endpoint.ts",
            "**/services/**/src/endpoints/**/*.ts",
            "**/services/**/src/handler.ts",
            "**/services/**/src/handlers/**/*.ts",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "export default (event) => process(event);",
            "export default async (event) => handle(event);",
            "export default async function handler(event) { return ok(); }",
            "const c = new EventConsumer();",
            "import { eventConsumer } from \"./bus\";",
            "const ep = createEndpoint(spec);",
            "registerEndpoint(api, def);",
            "const router = createRouter();",
            "await handleRequest(req);",
            "const r = routeHandler(req);",
            "export const POST = withSchema(schema, handler);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        per_line(
            "service-entry-point",
            &[
                (
                    jre!(r"export\s+default\s+(async\s+)?(function\s*)?\("),
                    "Lambda default export handler (weak candidate)",
                ),
                (
                    jre!(r"export\s+default\s+async\s+function\b"),
                    "Lambda default export handler (weak candidate)",
                ),
                (
                    jre!(r"eventConsumer|event-consumer|EventConsumer"),
                    "Event consumer entry point (weak candidate)",
                ),
                (
                    jre!(r"createEndpoint|registerEndpoint"),
                    "Service endpoint registration (weak candidate)",
                ),
                (
                    jre!(r"handleRequest|routeHandler|createRouter"),
                    "Request handler (weak candidate)",
                ),
                (jre!(r"withSchema\s*\("), "withSchema route handler (weak candidate)"),
            ],
            content,
        )
    }
}
