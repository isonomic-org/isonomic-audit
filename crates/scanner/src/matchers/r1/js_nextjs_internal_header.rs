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
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
