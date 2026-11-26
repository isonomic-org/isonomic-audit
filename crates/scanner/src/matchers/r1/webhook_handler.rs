// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/webhook-handler.ts`.

use crate::prelude::*;

pub struct WebhookHandler;

impl Matcher for WebhookHandler {
    fn slug(&self) -> &str {
        "webhook-handler"
    }

    fn description(&self) -> &str {
        "Webhook endpoints that receive external payloads — must verify signatures"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/*webhook*/**/*.{ts,tsx,js,jsx}",
            "**/*hook*/**/route.{ts,js}",
            "**/api/**/route.{ts,js}",
            "**/services/**/src/**/*.ts",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "export async function POST(req) { /* webhook */ return ok(); }",
            "export const handler = async (req) => { /* webhook */ };",
            "// webhook route\nexport function POST(req) { return ok(); }",
            "export async function webhookHandler(req) { return ok(); }",
            "export const webhookRoute = (req) => process(req);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
