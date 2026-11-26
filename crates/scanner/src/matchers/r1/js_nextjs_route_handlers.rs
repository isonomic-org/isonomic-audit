// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-route-handlers.ts`.

use crate::prelude::*;

pub struct JsNextjsRouteHandlers;

impl Matcher for JsNextjsRouteHandlers {
    fn slug(&self) -> &str {
        "all-route-handlers"
    }

    fn description(&self) -> &str {
        "All route.ts HTTP handlers — comprehensive entry point coverage (weak candidate)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/route.{ts,tsx,js,jsx}", "**/route.*.{ts,tsx,js,jsx}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export async function GET(request) { return Response.json({}) }",
            "export async function POST(request: Request) { return Response.json({ ok: true }) }",
            "export const PUT = async (req) => Response.json({})",
            "export const PATCH = async (req: Request) => Response.json({})",
            "export function DELETE(request) { return new Response(null, { status: 204 }) }",
            "export async function HEAD(request) { return new Response() }",
            "export const OPTIONS = (req) => new Response()",
            "export default async function (req, res) { res.json({}) }",
            "export default function (req, res) { res.send('ok') }",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
