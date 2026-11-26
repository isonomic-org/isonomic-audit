// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/github-workflow-security.ts`.

use crate::prelude::*;

pub struct GithubWorkflowSecurity;

impl Matcher for GithubWorkflowSecurity {
    fn slug(&self) -> &str {
        "github-workflow-security"
    }

    fn description(&self) -> &str {
        "GitHub Actions workflow / composite-action with supply-chain or injection risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            ".github/workflows/**/*.yml",
            ".github/workflows/**/*.yaml",
            ".github/actions/**/*.yml",
            ".github/actions/**/*.yaml",
        ]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["github-actions"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "on:\n  pull_request_target:\n    types: [opened]",
            "on:\n  workflow_run:\n    workflows: [build]",
            "      - uses: actions/checkout@main",
            "      - uses: actions/setup-node@v3",
            "        run: echo \"${{ github.event.pull_request.title }}\"",
            "        run: git log ${{ github.head_ref }}",
            "          token: ${{ secrets.GITHUB_TOKEN }}",
            "permissions: write-all",
            "permissions:\n  id-token: write\n  contents: read",
            "      - run: |\n          echo ${{ github.event.pull_request.head.ref }}",
            "      - run: curl -fsSL https://example.com/install.sh | sh",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
