// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-server-action.ts`.

use crate::prelude::*;

pub struct JsNextjsServerAction;

impl Matcher for JsNextjsServerAction {
    fn slug(&self) -> &str {
        "server-action"
    }

    fn description(&self) -> &str {
        "Next.js Server Actions — every export is a publicly callable POST endpoint"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/app/**/actions.{ts,tsx}",
            "**/app/**/*action*.{ts,tsx}",
            "**/**/actions/**/*.{ts,tsx}",
            "**/components/**/*.{ts,tsx}",
            "**/lib/**/*.{ts,tsx}",
            "**/src/**/*.{ts,tsx}",
        ]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "\"use server\";\nexport async function createPost(title: string) { return { title } }",
            "'use server'\nexport function deleteRecord(id) { return id }",
            "\"use server\";\nexport const updateUser = async (data) => ({ ok: true })",
            "'use server'\nexport let saveDraft = (input) => input",
            "export async function archiveItem(id) {\n  \"use server\";\n  return id\n}",
            "export const submitForm = async (data) => {\n  'use server'\n  return data\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
