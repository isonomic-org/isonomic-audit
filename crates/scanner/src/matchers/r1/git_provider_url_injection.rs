// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/git-provider-url-injection.ts`.
// generated

use crate::prelude::*;

pub struct GitProviderUrlInjection;

impl Matcher for GitProviderUrlInjection {
    fn slug(&self) -> &str {
        "git-provider-url-injection"
    }

    fn description(&self) -> &str {
        "Git provider API URLs constructed with interpolated user input — path injection risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const url = `https://api.github.com/repos/${owner}/${repo}`;",
            "await fetch(`https://api.github.com/orgs/${org}/members`);",
            "const link = `https://github.com/${user}/${repo}/commits`;",
            "const url = `https://gitlab.com/api/v4/projects/${id}`;",
            "const url = `https://bitbucket.org/api/2.0/repositories/${slug}`;",
            "const u = `https://git.example.com/repos/${slug}`;",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "git-provider-url-injection",
            &[
                (jre!(r#"api\.github\.com[^`'"]{0,200}\$\{"#), "GitHub API URL with interpolation"),
                (jre!(r#"github\.com\/[^`'"]{0,200}\$\{"#), "GitHub URL with interpolated path"),
                (jre!(r#"gitlab\.com[^`'"]{0,200}\$\{"#), "GitLab URL with interpolation"),
                (jre!(r#"bitbucket\.org[^`'"]{0,200}\$\{"#), "Bitbucket URL with interpolation"),
                (
                    jre!(r"`https?:\/\/[^`]{0,80}git[^`]{0,80}\$\{"),
                    "Git provider URL with interpolation",
                ),
            ],
            content,
        )
    }
}
