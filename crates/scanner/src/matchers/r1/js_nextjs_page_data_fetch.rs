// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-page-data-fetch.ts`.

use crate::prelude::*;

pub struct JsNextjsPageDataFetch;

impl Matcher for JsNextjsPageDataFetch {
    fn slug(&self) -> &str {
        "page-data-fetch"
    }

    fn description(&self) -> &str {
        "Server Component pages reading searchParams/params for data fetching — IDOR/SSRF risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/app/**/page.{ts,tsx}", "**/pages/**/*.{ts,tsx}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export default async function Page({ searchParams }) {\n  const id = searchParams.get('id');\n  const data = await fetch('/api/x?id=' + id);\n  return null\n}",
            "export default async function Page({ params }) {\n  const r = await fetch('/api/users/' + params.id);\n  return null\n}",
            "export default async function Page({ searchParams }) {\n  const q = searchParams['q'];\n  const data = await fetchApi('/search?q=' + q);\n  return null\n}",
            "export async function getServerSideProps(ctx) {\n  const data = await fetch('/api/foo?id=' + ctx.query.id);\n  return { props: { data, query: ctx.params.id } }\n}",
            "export async function getStaticProps(ctx) {\n  const data = await fetch('/api/items/' + ctx.params.slug);\n  return { props: { data } }\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let has_params = jre!(r"searchParams|params\.\w+").is_match(content);
        let has_fetch =
            jre!(r"fetch\(|fetchApi|getServerSideProps|getStaticProps").is_match(content);
        if !has_params || !has_fetch {
            return Vec::new();
        }
        let lines = lines(content);
        for (i, line) in lines.iter().enumerate() {
            if jre!(r"searchParams\.get|searchParams\[|params\.\w+").is_match(line)
                && jre!(r"fetch|Api|query").is_match(&span(&lines, i, i + 10))
            {
                return vec![hit_win(
                    "page-data-fetch",
                    &lines,
                    i,
                    1,
                    4,
                    "Page reads URL params and fetches data — verify auth scoping",
                )];
            }
        }
        Vec::new()
    }
}
