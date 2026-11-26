// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-astro-endpoint.ts`.
// generated

use crate::prelude::*;

pub struct JsAstroEndpoint;

impl Matcher for JsAstroEndpoint {
    fn slug(&self) -> &str {
        "js-astro-endpoint"
    }

    fn description(&self) -> &str {
        "Astro API endpoints and SSR routes (gated on Astro)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/pages/**/*.{ts,js}", "**/pages/api/**/*.{ts,js}", "**/src/pages/**/*.astro"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["astro"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export const GET: APIRoute = async ({ request }) => {}",
            "export async function POST({ request }) { return new Response(null) }",
            "export const PUT = ({ request }) => {}",
            "export function DELETE({ params }) {}",
            "export const ALL: APIRoute = async ({ request }) => {}",
            "const url = Astro.request.url",
            "const token = Astro.cookies.get(\"session\")",
            "const id = Astro.params.id",
            "export const prerender = false",
            "cookies.set(\"session\", value, { httpOnly: true })",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "js-astro-endpoint",
            &[
                (
                    jre!(
                        r"export\s+(?:async\s+)?(?:const|function)\s+(GET|POST|PUT|PATCH|DELETE|ALL)\b"
                    ),
                    "Astro endpoint method export",
                ),
                (jre!(r"\bAstro\.(?:request|cookies|params|url)\b"), "Astro.* request accessor"),
                (jre!(r"\bexport\s+const\s+prerender\s*="), "prerender flag (SSR / SSG split)"),
                (jre!(r"\bSetCookie\s*\(|cookies\.set\s*\("), "cookie write — auth surface"),
            ],
            content,
        )
    }
}
