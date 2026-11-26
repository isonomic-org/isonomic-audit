// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-use-server-export.ts`.

use crate::prelude::*;

pub struct JsNextjsUseServerExport;

impl Matcher for JsNextjsUseServerExport {
    fn slug(&self) -> &str {
        "use-server-export"
    }

    fn description(&self) -> &str {
        "Server Action files that export functions accepting identity/auth objects as parameters — trusting client input"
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
            "\"use server\";\nexport async function deletePost(owner: string, postId: string) { return { owner, postId } }",
            "'use server'\nexport async function transferFunds(authenticatedOwner, target, amount) { return { authenticatedOwner } }",
            "\"use server\";\nexport function getProfile(user) { return user }",
            "'use server'\nexport async function logEvent(session: any, event: string) { return { session, event } }",
            "\"use server\";\nexport function setRole(actor, role) { return { actor, role } }",
            "'use server'\nexport async function audit(caller: string, action: string) { return { caller, action } }",
            "\"use server\";\nexport async function actAs(\n  identity: string,\n  payload: any,\n) { return { identity, payload } }",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
