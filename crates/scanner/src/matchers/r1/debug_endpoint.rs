// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/debug-endpoint.ts`.

use crate::prelude::*;

pub struct DebugEndpoint;

impl Matcher for DebugEndpoint {
    fn slug(&self) -> &str {
        "debug-endpoint"
    }

    fn description(&self) -> &str {
        "Dev/debug/test endpoints that might be reachable in production"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/api/debug/**/*.{ts,tsx}",
            "**/api/test/**/*.{ts,tsx}",
            "**/api/dev/**/*.{ts,tsx}",
            "**/api/**/debug*/*.{ts,tsx}",
            "**/api/**/*.{ts,tsx,js}",
            "**/app/api/**/*.{ts,tsx}",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "// debug endpoint for inspecting state\nexport async function GET(req: Request) {\n  return Response.json({ env: process.env });\n}",
            "// test endpoint — internal use only\nexport const POST = async (req) => {\n  return new Response(\"ok\");\n};",
            "// dev only handler\nexport function DELETE() {\n  return new Response(null, { status: 204 });\n}",
            "// uses x-debug header to dump internals\nexport async function PUT(req) {\n  if (req.headers.get(\"x-debug\")) return Response.json(state);\n  return new Response(\"ok\");\n}",
            "// development only — do not ship\nif (process.env.NODE_ENV !== 'production') {\n  console.log(\"debug\");\n}\nexport async function GET() { return new Response(\"ok\"); }",
            "// x-internal toggles debug responses\nexport const GET = async (req) => new Response(\"hi\");",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let is_debug_path =
            jre!(r"\/debug|\/test\/|\/dev\/|\/internal\/|\/admin\/").is_match(file_path);
        let has_debug_code =
            jre!(r"debug.*endpoint|test.*endpoint|dev.*only|development.*only").is_match(content);
        let has_debug_headers = jre!(r"x-debug|x-test-|x-internal").is_match(content);
        let has_env_gate = jre!(
            r#"process\.env\.NODE_ENV\s*[!=]==?\s*['"]production['"]|process\.env\.NODE_ENV\s*[!=]==?\s*['"]development['"]"#
        )
        .is_match(content);
        if !is_debug_path && !has_debug_code && !has_debug_headers {
            return Vec::new();
        }
        let lines = lines(content);
        let handler = jre!(
            r"export\s+(async\s+)?function\s+(GET|POST|PUT|DELETE)|export\s+(const\s+)?(GET|POST|PUT|DELETE)\s*="
        );
        for (i, line) in lines.iter().enumerate() {
            if handler.is_match(line) {
                let label = if has_env_gate {
                    format!(
                        "Debug/test endpoint with env gate (verify {} not reachable in prod)",
                        if is_debug_path { "path" } else { "code" }
                    )
                } else {
                    "Debug/test endpoint WITHOUT env gate — may be reachable in production"
                        .to_owned()
                };
                return vec![hit_win("debug-endpoint", &lines, i, 1, 3, &label)];
            }
        }
        Vec::new()
    }
}
