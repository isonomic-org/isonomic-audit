// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-middleware-only-auth.ts`.

use crate::prelude::*;

pub struct JsNextjsMiddlewareOnlyAuth;

impl Matcher for JsNextjsMiddlewareOnlyAuth {
    fn slug(&self) -> &str {
        "nextjs-middleware-only-auth"
    }

    fn description(&self) -> &str {
        "Route handlers in protected route groups without their own auth check — relying solely on Next.js middleware"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/app/**(protected)**/route.{ts,tsx}",
            "**/app/**(dashboard)**/route.{ts,tsx}",
            "**/app/**(auth)**/route.{ts,tsx}",
            "**/app/api/**/route.{ts,tsx}",
        ]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export async function GET(request) { return Response.json({ ok: true }) }",
            "export async function POST(request: Request) { const body = await request.json(); return Response.json(body) }",
            "export const PUT = async (req) => Response.json({})",
            "export const PATCH = async (req: Request) => Response.json({})",
            "export function DELETE(request) { return new Response(null, { status: 204 }) }",
            "export const GET = async () => Response.json([])",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const isRoute = /route\.(ts|tsx)$/.test(
        let _ = (content, file_path);
        Vec::new()
    }
}
