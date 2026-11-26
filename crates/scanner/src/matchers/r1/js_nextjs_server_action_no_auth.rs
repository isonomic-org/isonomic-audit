// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-server-action-no-auth.ts`.

use crate::prelude::*;

pub struct JsNextjsServerActionNoAuth;

impl Matcher for JsNextjsServerActionNoAuth {
    fn slug(&self) -> &str {
        "server-action-no-auth"
    }

    fn description(&self) -> &str {
        "Server Action exports without any auth call — every export is a public POST endpoint"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "\"use server\";\nexport async function createUser(name: string) { return { name } }",
            "'use server'\nexport function deleteAccount(id) { return id }",
            "export async function doThing(x) {\n  \"use server\";\n  return x\n}",
            "\"use server\";\nexport async function fetchSecret() {\n  return { secret: 'no auth call' }\n}",
            "\"use server\";\nexport async function getProfile(id) {\n  const session = await getSession();\n  return { id, session }\n}",
            "\"use server\";\nexport async function adminWipe() {\n  await requireAuth();\n  return { ok: true }\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
