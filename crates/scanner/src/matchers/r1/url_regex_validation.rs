// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/url-regex-validation.ts`.

use crate::prelude::*;

pub struct UrlRegexValidation;

impl Matcher for UrlRegexValidation {
    fn slug(&self) -> &str {
        "url-regex-validation"
    }

    fn description(&self) -> &str {
        "Regex-based URL/hostname validation with .+ or .* patterns — bypassable"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const re = new RegExp(\"https?://.+\\\\.example\\\\.com\");\nif (re.test(url)) ok();",
            "if (/^https?:\\/\\/.+\\.trusted\\.com/.test(url)) ok();",
            "const ok = /https?:.+\\.example\\.com/.test(url);",
            "const re = /https?:.*\\.foo\\.com/;\nif (re.test(url)) good();",
            "const u = new URL(req.query.target);",
            "const u = new URL(params.url);",
            "const u = new URL(body.callbackUrl);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
