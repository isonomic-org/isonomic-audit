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
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        if jre!(r"\.client\.(ts|tsx|js|mjs)$").is_match(file_path) {
            return Vec::new();
        }
        if !jre!(r"\bfetch\s*\(|\baxios\b|\bgot\s*\(|\bundici\b|\bnode-fetch\b|\bphin\b")
            .is_match(content)
        {
            return Vec::new();
        }
        const SLUG: &str = "untrusted-redirect-following";
        let url_var = jre!(
            r"\b(?:url|targetUrl|callbackUrl|redirectUrl|webhookUrl|companyUrl|websiteUrl|domainUrl|imageUrl|fetchUrl|next|return_to|returnTo|destination|location)\b"
        );
        let call = jre!(
            r"\b(?:fetch|axios\.\s*(?:get|post|put|delete|head)|got|got\.\s*(?:get|post))\s*\(\s*([^,)]+)"
        );
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if jre!(r#"\bredirect\s*:\s*["']follow["']"#).is_match(line) {
                out.push(hit(
                    SLUG,
                    &lines,
                    i,
                    "explicit redirect: 'follow' — verify URL is allowlisted",
                ));
                continue;
            }
            let Some(c) = call.captures(line) else { continue };
            let arg = &c[1];
            if !url_var.is_match(arg) {
                continue;
            }
            if jre!(r#"\bredirect\s*:\s*["'](?:manual|error)["']"#).is_match(&span(
                &lines,
                i,
                i + 5,
            )) {
                continue;
            }
            let shown: String = arg.chars().take(40).collect();
            let label =
                format!("fetch({}) — default redirect: follow + caller-style URL", js_trim(&shown));
            out.push(hit_win(SLUG, &lines, i, 1, 3, &label));
        }
        out
    }
}
