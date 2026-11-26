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
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let is_webhook = jre!(r"webhook", "i").is_match(file_path)
            || jre!(r"webhook", "i").is_match(content)
            || jre!(r"hook.*route", "i").is_match(file_path);
        if !is_webhook {
            return Vec::new();
        }
        let lines = lines(content);
        let has_verification =
            jre!(r"verifySignature|verify.*signature|hmac|createHmac|timingSafeEqual", "i")
                .is_match(content);
        let label = "Webhook handler (verify signature validation)";
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if jre!(r"webhook", "i").is_match(line)
                && jre!(r"export|handler|POST|route", "i").is_match(line)
            {
                let pattern = if has_verification {
                    format!("{label} — has signature verification")
                } else {
                    format!("{label} — NO signature verification found")
                };
                out.push(hit("webhook-handler", &lines, i, &pattern));
                break;
            }
        }
        out
    }
}
