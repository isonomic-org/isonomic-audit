// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-sveltekit-route.ts`.
// generated

use crate::prelude::*;

pub struct JsSveltekitRoute;

impl Matcher for JsSveltekitRoute {
    fn slug(&self) -> &str {
        "js-sveltekit-route"
    }

    fn description(&self) -> &str {
        "SvelteKit endpoint and load handlers (gated on SvelteKit)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/+page.server.{ts,js}", "**/+server.{ts,js}", "**/+layout.server.{ts,js}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["sveltekit"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export const GET = async ({ request }) => json({});",
            "export async function POST({ request }) { return new Response(); }",
            "export const PUT = async () => json({});",
            "export async function DELETE({ params }) {}",
            "export const load = async ({ locals }) => ({ user: locals.user });",
            "export async function load({ params, fetch }) {}",
            "export const actions = { default: async ({ request }) => {} };",
            "throw redirect(302, \"/login\");",
            "throw error(401, \"unauthorized\");",
            "return fail(400, { message });",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "js-sveltekit-route",
            &[
                (
                    jre!(
                        r"export\s+(?:async\s+)?(?:const|function)\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b"
                    ),
                    "+server method handler",
                ),
                (
                    jre!(r"export\s+(?:async\s+)?(?:const|function)\s+load\b"),
                    "+page.server.ts / +layout.server.ts load function",
                ),
                (
                    jre!(r"export\s+const\s+actions\s*[:=]"),
                    "+page.server.ts actions export (form actions)",
                ),
                (jre!(r"\b(?:fail|redirect|error)\s*\("), "SvelteKit response helper"),
            ],
            content,
        )
    }
}
