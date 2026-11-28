// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-internal-header.ts`.

use crate::prelude::*;

pub struct JsNextjsInternalHeader;

impl Matcher for JsNextjsInternalHeader {
    fn slug(&self) -> &str {
        "framework-internal-header"
    }

    fn description(&self) -> &str {
        "Reads/writes of Next.js internal headers (x-middleware-*, x-next-*, __Next-*)"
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
            "const subreq = headers.get('x-middleware-subrequest');",
            "res.headers.set('x-middleware-rewrite', target);",
            "res.headers.set('x-middleware-redirect', loc);",
            "if (req.headers.get('x-middleware-prefetch')) return;",
            "headers['x-next-prerender-bypass'] = token;",
            "const tags = res.headers.get('x-next-cache-tags');",
            "if (req.headers['__Next-Action']) handle();",
            "const id = req.headers.get('next-action-id');",
            "const tree = req.headers.get('next-router-state-tree');",
            "if (req.headers.get('rsc')) return rscResponse();",
            "const original = req.headers.get('next-url');",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
        {
            return Vec::new();
        }
        let re = jre!(
            r#"['"`](x-middleware-subrequest|x-middleware-prefetch|x-middleware-rewrite|x-middleware-redirect|x-middleware-next|x-middleware-cookie|x-middleware-set-cookie|x-middleware-override-headers|x-middleware-skip|x-next-prerender-bypass|x-next-revalidated-tags|x-next-cache-tags|x-next-debug-logging|__Next-Action|next-action-id|next-router-state-tree|next-router-prefetch|next-router-segment-prefetch|rsc|next-url)['"`]"#,
            "i"
        );
        let lines = lines(content);
        let mut hit_lines = Vec::new();
        let mut labels: Vec<String> = Vec::new();
        let mut first = None;
        for (i, line) in lines.iter().enumerate() {
            let Some(c) = re.captures(line) else { continue };
            hit_lines.push(line_no(i));
            let label = c[1].to_lowercase();
            if !labels.contains(&label) {
                labels.push(label);
            }
            first.get_or_insert_with(|| snippet(&lines, i));
        }
        match first {
            Some(snippet) => {
                let label = labels.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
                vec![CandidateMatch::new("framework-internal-header", &hit_lines, snippet, &label)]
            }
            None => Vec::new(),
        }
    }
}
