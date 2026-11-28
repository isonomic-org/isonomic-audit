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
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
        {
            return Vec::new();
        }
        let framework = jre!(r"(?:^|\/)packages\/(?:next|next-server|next-mdx|next-codemod|next-bundle-analyzer)\/src\/")
            .is_match(file_path)
            || jre!(r"(?:^|\/)src\/server\/").is_match(file_path)
            || jre!(r"(?:^|\/)src\/lib\/router-utils\/").is_match(file_path);
        if !framework {
            return Vec::new();
        }
        let fetch = jre!(r"\b(?:globalThis\.|window\.)?fetch\s*\(");
        let taint = jre!(
            r"\b(?:req\.(?:url|query|headers|body)|request\.(?:url|nextUrl|headers|query|body)|searchParams\.get\b|new\s+URL\s*\(\s*req\b|nextUrl\.(?:searchParams|pathname)|getRequestMeta\b|request\.cookies)"
        );
        let lines = lines(content);
        let mut hit_lines = Vec::new();
        let mut first = None;
        for (i, line) in lines.iter().enumerate() {
            if !fetch.is_match(line) || !taint.is_match(&around(&lines, i, 8, 6)) {
                continue;
            }
            hit_lines.push(line_no(i));
            first.get_or_insert_with(|| around(&lines, i, 3, 4));
        }
        match first {
            Some(snippet) => vec![CandidateMatch::new(
                "framework-untrusted-fetch",
                &hit_lines,
                snippet,
                "fetch in framework code with URL from req/headers/query/body",
            )],
            None => Vec::new(),
        }
    }
}
