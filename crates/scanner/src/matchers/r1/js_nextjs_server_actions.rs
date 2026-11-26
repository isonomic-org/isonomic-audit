// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-server-actions.ts`.

use crate::prelude::*;

pub struct JsNextjsServerActions;

impl Matcher for JsNextjsServerActions {
    fn slug(&self) -> &str {
        "all-server-actions"
    }

    fn description(&self) -> &str {
        "All \"use server\" exported functions — every export is a public POST endpoint (weak candidate)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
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
            "'use server'\nexport function deleteAccount(id) { return { id } }",
            "\"use server\";\nexport const updateProfile = async (data) => ({ ok: true })",
            "'use server'\nexport let fetchData = (q) => q",
            "export async function doThing(x) {\n  \"use server\";\n  return x\n}",
            "export const archiveItem = async (id) => {\n  'use server'\n  return id\n}",
            "\"use server\";\nexport async function getList() {\n  return []\n}\nexport function helper() {}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
