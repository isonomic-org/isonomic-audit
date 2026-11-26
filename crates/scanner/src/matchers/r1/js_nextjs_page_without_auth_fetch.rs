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
        // PORT-PENDING: statement const hasParamFetch =       /params\.\w+
        let _ = (content, file_path);
        Vec::new()
    }
}
