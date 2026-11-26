// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/missing-auth.ts`.

use crate::prelude::*;

pub struct MissingAuth;

impl Matcher for MissingAuth {
    fn slug(&self) -> &str {
        "missing-auth"
    }

    fn description(&self) -> &str {
        "All HTTP request entry points — flagged as weak candidates for auth review"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/api/**/*.{ts,tsx,js,jsx}",
            "**/app/api/**/*.{ts,tsx,js,jsx}",
            "**/pages/api/**/*.{ts,tsx,js,jsx}",
            "**/routes/**/*.{ts,tsx,js,jsx}",
            "**/server/**/*.{ts,tsx,js,jsx}",
            "**/*.{ts,tsx,js,jsx}",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "export async function GET(req) { return Response.json({}); }",
            "export function POST(req) { return new Response(\"\"); }",
            "export const GET = async () => Response.json({});",
            "export let PUT = (req) => new Response(\"\");",
            "export default async function handler(req, res) { res.json({}); }",
            "export default function (req, res) { res.end(); }",
            "router.get(\"/items\", (req, res) => res.json([]));",
            "app.post(\"/login\", handler);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const hasBackendAuth = [       /withSche
        let _ = (content, file_path);
        Vec::new()
    }
}
