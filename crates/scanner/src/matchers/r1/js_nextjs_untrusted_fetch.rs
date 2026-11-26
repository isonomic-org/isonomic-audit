// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-untrusted-fetch.ts`.

use crate::prelude::*;

pub struct JsNextjsUntrustedFetch;

impl Matcher for JsNextjsUntrustedFetch {
    fn slug(&self) -> &str {
        "framework-untrusted-fetch"
    }

    fn description(&self) -> &str {
        "Framework code calling fetch with a URL derived from request input"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "const url = req.url;\nconst res = await fetch(url);",
            "const target = request.headers.get('x-target');\nconst data = await fetch(target);",
            "const u = new URL(req.url);\nawait fetch(u.searchParams.get('href'));",
            "const upstream = req.query.upstream;\nawait globalThis.fetch(upstream);",
            "const path = request.nextUrl.searchParams.get('path');\nconst r = await fetch(path);",
            "const meta = getRequestMeta(req, 'origin');\nconst r = await fetch(meta + '/api');",
            "const cookieVal = request.cookies.get('redirect')?.value;\nconst r = await fetch(cookieVal);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const isFrameworkPath =       /(?:^|\/)p
        let _ = (content, file_path);
        Vec::new()
    }
}
