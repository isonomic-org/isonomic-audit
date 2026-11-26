// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-catch-all-route-auth.ts`.

use crate::prelude::*;

pub struct JsNextjsCatchAllRouteAuth;

impl Matcher for JsNextjsCatchAllRouteAuth {
    fn slug(&self) -> &str {
        "catch-all-route-auth"
    }

    fn description(&self) -> &str {
        "Catch-all routes and Payload CMS endpoints — verify auth covers all sub-paths"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/[[...rest]]/**/*.{ts,tsx}",
            "**/[...slug]/**/*.{ts,tsx}",
            "**/[...path]/**/*.{ts,tsx}",
            "**/(payload)/**/*.{ts,tsx}",
            "**/graphql/route.{ts,tsx}",
            "**/app/api/**/*.{ts,tsx}",
        ]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export async function GET(request) { return Response.json({}) }",
            "export async function POST(request: Request) { const body = await request.json(); return Response.json(body) }",
            "export const PUT = async (req) => Response.json({})",
            "export const PATCH = async (req: Request) => Response.json({})",
            "export function DELETE(request) { return new Response(null, { status: 204 }) }",
            "export async function GET() { await requireAuth(); return Response.json({}) }",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
