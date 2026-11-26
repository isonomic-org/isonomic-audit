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
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        if !jre!(r"route\.(ts|tsx)$").is_match(file_path) {
            return Vec::new();
        }
        let handler = jre!(
            r"export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)|export\s+(const\s+)?(GET|POST|PUT|PATCH|DELETE)\s*="
        );
        if !handler.is_match(content) {
            return Vec::new();
        }
        let has_backend_auth = [
            jre!(r"withSchema\s*\("),
            jre!(r"withAuthentication\s*\("),
            jre!(r"getSession\s*\("),
            jre!(r"auth\s*\(\s*\)"),
            jre!(r"requireAuth"),
            jre!(r"verifyToken"),
            jre!(r"authMiddleware"),
            jre!(r"withAuth\s*\("),
        ]
        .iter()
        .any(|p| p.is_match(content));
        if has_backend_auth {
            return Vec::new();
        }
        let protected = jre!(r"\(protected\)|\(dashboard\)|\(auth\)").is_match(file_path);
        let lines = lines(content);
        for (i, line) in lines.iter().enumerate() {
            if handler.is_match(line) {
                let label = if protected {
                    "Route in protected group with no backend auth — relies solely on Next.js middleware"
                } else {
                    "API route without backend auth check (weak candidate)"
                };
                return vec![hit_win("nextjs-middleware-only-auth", &lines, i, 1, 3, label)];
            }
        }
        Vec::new()
    }

}
