// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-remix-route.ts`.
// generated

use crate::prelude::*;

pub struct JsRemixRoute;

impl Matcher for JsRemixRoute {
    fn slug(&self) -> &str {
        "js-remix-route"
    }

    fn description(&self) -> &str {
        "Remix route loaders and actions (gated on Remix)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/app/routes/**/*.{ts,tsx,js,jsx}", "**/routes/**/*.{ts,tsx,js,jsx}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["remix"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export const loader = async ({ request }) => json({});",
            "export const action = async ({ request }) => redirect(\"/x\");",
            "export async function loader({ request }) { return json({}); }",
            "export async function action({ request }) {}",
            "export default function Route() { return null; }",
            "return json({ user }, { headers: { \"Set-Cookie\": session } });",
            "await requireUserId(request);",
            "const userId = await requireUser(request);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "js-remix-route",
            &[
                (
                    jre!(r"export\s+(?:async\s+)?(?:const|function)\s+(?:loader|action)\b"),
                    "Remix loader/action export",
                ),
                (
                    jre!(r"export\s+default\s+function\s+\w+"),
                    "Remix default export route component",
                ),
                (
                    jre!(r"\bjson\s*\(\s*\{[^}]*\}\s*,\s*\{\s*headers"),
                    "json() with custom headers (auth response)",
                ),
                (jre!(r"\brequireUser(?:Id)?\s*\("), "common Remix auth helper"),
            ],
            content,
        )
    }
}
