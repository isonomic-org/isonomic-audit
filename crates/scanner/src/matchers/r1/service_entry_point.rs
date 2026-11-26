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
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
