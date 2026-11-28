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
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let is_catch_all = jre!(r"\[\[\.\.\.|\[\.\.\.").is_match(file_path);
        let is_payload = jre!(r"\(payload\)|payload.*graphql|GRAPHQL_POST|GRAPHQL_GET")
            .is_match(content)
            || jre!(r"\(payload\)").is_match(file_path);
        let is_graphql = jre!(r"graphql", "i").is_match(file_path);
        if !is_catch_all && !is_payload && !is_graphql {
            return Vec::new();
        }
        let has_auth = [
            jre!(r"withAuthentication\s*\("),
            jre!(r"withSchema\s*\("),
            jre!(r"getSession\s*\("),
            jre!(r"auth\s*\(\s*\)"),
            jre!(r"requireAuth"),
            jre!(r"verifyToken"),
        ]
        .iter()
        .any(|p| p.is_match(content));
        let lines = lines(content);
        let handler = jre!(
            r"export\s+(async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)|export\s+(const\s+)?(GET|POST|PUT|DELETE|PATCH)\s*="
        );
        for (i, line) in lines.iter().enumerate() {
            if handler.is_match(line) {
                let label = if is_catch_all {
                    format!(
                        "Catch-all route handler{}",
                        if has_auth { " (has auth)" } else { " — NO auth on catch-all" }
                    )
                } else {
                    format!(
                        "Payload/GraphQL endpoint{}",
                        if has_auth { " (has auth)" } else { " — NO auth" }
                    )
                };
                return vec![hit_win("catch-all-route-auth", &lines, i, 1, 3, &label)];
            }
        }
        Vec::new()
    }
}
