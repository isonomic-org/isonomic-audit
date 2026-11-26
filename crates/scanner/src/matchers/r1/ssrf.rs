// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/ssrf.ts`.

use crate::prelude::*;

pub struct Ssrf;

impl Matcher for Ssrf {
    fn slug(&self) -> &str {
        "ssrf"
    }

    fn description(&self) -> &str {
        "HTTP requests with dynamic/user-controlled URLs"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "fetch(req.body.url);",
            "fetch(query.target);",
            "fetch(searchParams.get('u'));",
            "fetch(input.url);",
            "axios.get(req.body.endpoint);",
            "axios.post(params.url, data);",
            "axios(query.target);",
            "got(body.url);",
            "ky(payload.url);",
            "superagent(ctx.url);",
            "https.get(req.query.target);",
            "https.request(`https://api/${req.body.host}`);",
            "page.goto(req.body.url);",
            "browser.goto(params.target);",
            "page.setContent(req.body.html);",
            "fetch(headers().get('x-target'));",
            "fetch(cookies().get('redirect')?.value);",
            "axios.post(formData.get('url'));",
            "new URL(req.query.target);",
            "new URL(nextUrl.searchParams.get('href'));",
            "fetch(`${userBase}/items`);",
            "const target = `https://${req.body.host}`;",
            "const url = \"http://\" + req.query.host;",
            "const targetUrl = req.query.url;",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches = regexMatcher(       "ssr
        let _ = (content, file_path);
        Vec::new()
    }
}
