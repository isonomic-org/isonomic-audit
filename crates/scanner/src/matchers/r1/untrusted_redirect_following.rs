// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/untrusted-redirect-following.ts`.

use crate::prelude::*;

pub struct UntrustedRedirectFollowing;

impl Matcher for UntrustedRedirectFollowing {
    fn slug(&self) -> &str {
        "untrusted-redirect-following"
    }

    fn description(&self) -> &str {
        "Server-side fetch follows redirects — SSRF bypass risk if URL is caller-influenced"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "await fetch(targetUrl, { redirect: \"follow\" });",
            "await fetch(callbackUrl);",
            "const res = await fetch(redirectUrl);",
            "const r = await fetch(webhookUrl);",
            "await axios.get(companyUrl);",
            "await axios.post(websiteUrl, payload);",
            "await got(domainUrl);",
            "await got(imageUrl);\ngot.get(imageUrl);",
            "await fetch(fetchUrl, { method: \"GET\" });",
            "await fetch(returnTo, { method: \"GET\" });",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const HAS_OUTBOUND = /\bfetch\s*\(|\baxi
        let _ = (content, file_path);
        Vec::new()
    }
}
