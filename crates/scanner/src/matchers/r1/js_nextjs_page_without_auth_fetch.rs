// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-page-without-auth-fetch.ts`.

use crate::prelude::*;

pub struct JsNextjsPageWithoutAuthFetch;

impl Matcher for JsNextjsPageWithoutAuthFetch {
    fn slug(&self) -> &str {
        "page-without-auth-fetch"
    }

    fn description(&self) -> &str {
        "Server Component pages fetching resources by URL params without verifying user access"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/app/**/page.{ts,tsx}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export default async function Page({ params }) {\n  const data = await fetch('/api/orders/' + params.id);\n  return null\n}",
            "export default async function Page({ params }) {\n  const r = await fetchApi('/users/' + params.userId);\n  return null\n}",
            "export default async function Page({ params }) {\n  const session = await getServerSession();\n  const r = await fetch('/api/x/' + params.id);\n  return null\n}",
            "export default async function Page({ params }) {\n  const session = await auth();\n  const data = await fetch('/api/items/' + params.id);\n  return null\n}",
            "export default async function Page({ params }) {\n  await requireAuth();\n  const r = await fetch('/api/orgs/' + params.orgId);\n  return null\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let has_param_fetch = jre!(r"params\.\w+").is_match(content)
            && jre!(r"fetch|fetchApi|getServerSession").is_match(content);
        if !has_param_fetch {
            return Vec::new();
        }
        let has_access_check = jre!(
            r"auth|getSession|requireAuth|withAuthentication|checkAccess|verifyAccess|can\s*\("
        )
        .is_match(content);
        let lines = lines(content);
        for (i, line) in lines.iter().enumerate() {
            if jre!(r"params\.\w+").is_match(line)
                && jre!(r"fetch|Api|query").is_match(&span(&lines, i, i + 8))
            {
                let label = if has_access_check {
                    "Page fetches by URL param with auth (verify scoping)"
                } else {
                    "Page fetches by URL param WITHOUT access check — IDOR risk"
                };
                return vec![hit_win("page-without-auth-fetch", &lines, i, 1, 4, label)];
            }
        }
        Vec::new()
    }
}
