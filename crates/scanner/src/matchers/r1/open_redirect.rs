// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/open-redirect.ts`.
// generated

use crate::prelude::*;

pub struct OpenRedirect;

impl Matcher for OpenRedirect {
    fn slug(&self) -> &str {
        "open-redirect"
    }

    fn description(&self) -> &str {
        "Redirects with user-controlled URLs"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "redirect(req.body.next);",
            "redirect(query.target);",
            "redirect(`${origin}/${req.body.path}`);",
            "res.redirect(req.body.url);",
            "res.redirect(params.next);",
            "headers: { Location: req.body.next }",
            "window.location = params.next;",
            "const u = returnUrl;",
            "const r = redirectUrl;",
            "const x = returnTo;",
        ]
    }

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        regex_matcher(
            "open-redirect",
            &[
                (
                    jre!(r"redirect\s*\(\s*(req\.|request\.|params\.|query\.|body\.)"),
                    "redirect with request-derived URL",
                ),
                (jre!(r"redirect\s*\(\s*`[^`]*\$\{"), "redirect with interpolated URL"),
                (
                    jre!(r"res\.redirect\s*\(\s*(req\.|request\.|params\.|query\.|body\.)"),
                    "res.redirect with request-derived URL",
                ),
                (
                    jre!(r"Location.*:\s*(req\.|request\.|params\.|query\.|body\.)"),
                    "Location header from request data",
                ),
                (
                    jre!(r"window\.location\s*=\s*(req|params|query|searchParams)"),
                    "window.location from user input",
                ),
                (jre!(r"returnUrl|redirectUrl|returnTo|next.*url", "i"), "redirect URL parameter"),
            ],
            content,
        )
    }
}
