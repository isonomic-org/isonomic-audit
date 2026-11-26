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

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        let patterns = [
            (
                jre!(r"^\s*-\s*pull_request_target\b|^\s*pull_request_target\s*:"),
                "pull_request_target trigger",
            ),
            (jre!(r"^\s*-\s*workflow_run\b|^\s*workflow_run\s*:"), "workflow_run trigger"),
            (
                jre!(r"\buses\s*:\s*[\w-]+\/[\w./-]+@(?:main|master|v?\d+|develop)\s*$", "m"),
                "unpinned action ref (branch/major-tag)",
            ),
            (
                jre!(
                    r"\$\{\{\s*github\.event\.(?:pull_request|head_commit|comment|issue|review)\.\w+"
                ),
                "github.event interpolation in run:",
            ),
            (jre!(r"\$\{\{\s*github\.head_ref\s*\}\}"), "github.head_ref in script"),
            (jre!(r"\bsecrets\.[A-Z_][A-Z0-9_]+"), "secret reference"),
            (jre!(r"^\s*permissions\s*:\s*write-all\b"), "permissions: write-all"),
            (jre!(r"\bid-token\s*:\s*write\b"), "id-token: write (OIDC)"),
            (jre!(r"\brun\s*:\s*\|.*\$\{\{[^}]*\}\}", "s"), "run block interpolating expression"),
            (jre!(r"\bcurl\s+[^|]*\|\s*(?:sh|bash)\b"), "curl | sh in workflow"),
        ];
        let found = labeled_lines("github-workflow-security", &patterns, content, 4);
        if !found.is_empty() {
            return found;
        }
        // Fallback: any workflow file is part of the supply chain.
        let lines = lines(content);
        let Some(i) = lines.iter().position(|l| jre!(r"^\s*(?:on|jobs|name)\s*:").is_match(l))
        else {
            return Vec::new();
        };
        vec![CandidateMatch::new(
            "github-workflow-security",
            &[line_no(i)],
            span(&lines, i, i + 5),
            "GitHub workflow file (path-based, no specific risk pattern)",
        )]
    }
}
