// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/iam-permissions.ts`.

use crate::prelude::*;

pub struct IamPermissions;

impl Matcher for IamPermissions {
    fn slug(&self) -> &str {
        "iam-permissions"
    }

    fn description(&self) -> &str {
        "withAuthentication/IAM permission checks — audit for correct Action/Resource pairs"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/app/api/**/route.{ts,tsx}", "**/app/**/actions.{ts,tsx}", "**/api/**/*.{ts,tsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "export const POST = withAuthentication(handler, opts);",
            "const wrapped = withAuthentication(handler);",
            "const a = Action.READ_PROJECT.with(Resource.PROJECT);",
            "if (Action.UPDATE_TEAM && Resource.TEAM) ok();",
            "const opts = { permissions: [Action.READ.PROJECT] };",
            "permissions: [",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
