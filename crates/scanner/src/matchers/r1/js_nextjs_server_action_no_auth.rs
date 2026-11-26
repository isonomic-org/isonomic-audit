// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-server-action-no-auth.ts`.

use crate::prelude::*;

pub struct JsNextjsServerActionNoAuth;

impl Matcher for JsNextjsServerActionNoAuth {
    fn slug(&self) -> &str {
        "server-action-no-auth"
    }

    fn description(&self) -> &str {
        "Server Action exports without any auth call — every export is a public POST endpoint"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "\"use server\";\nexport async function createUser(name: string) { return { name } }",
            "'use server'\nexport function deleteAccount(id) { return id }",
            "export async function doThing(x) {\n  \"use server\";\n  return x\n}",
            "\"use server\";\nexport async function fetchSecret() {\n  return { secret: 'no auth call' }\n}",
            "\"use server\";\nexport async function getProfile(id) {\n  const session = await getSession();\n  return { id, session }\n}",
            "\"use server\";\nexport async function adminWipe() {\n  await requireAuth();\n  return { ok: true }\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path)
            || jre!(r"content\/|docs\/|\.mdx?$", "i").is_match(file_path)
        {
            return Vec::new();
        }
        let has_file_directive = jre!(r#"^['"]use server['"]"#).is_match(js_trim(content));
        let auth_calls = [
            jre!(r"getSession\s*\("),
            jre!(r"auth\s*\(\s*\)"),
            jre!(r"requireAuth"),
            jre!(r"withAuth"),
            jre!(r"verifyToken"),
            jre!(r"authUserAndTeamByAuthAPI"),
            jre!(r"isAuthenticated"),
            jre!(r"assertAuth"),
            jre!(r"checkAuth"),
            jre!(r"parseAuthToken"),
            jre!(r"withOidcTokenAuth"),
        ];
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let inline = i + 1 < lines.len()
                && jre!(r#"['"]use server['"]"#).is_match(lines[i + 1])
                && jre!(r"export\s+(async\s+)?function").is_match(line);
            let file_export =
                has_file_directive && jre!(r"export\s+(async\s+)?function\s+\w+").is_match(line);
            if !inline && !file_export {
                continue;
            }
            let body = span(&lines, i, i + 30);
            let has_auth = auth_calls.iter().any(|p| p.is_match(&body));
            let label = if has_auth {
                "Server Action with auth call (verify correctness)"
            } else {
                "Server Action WITHOUT any auth call — publicly callable"
            };
            out.push(hit_win("server-action-no-auth", &lines, i, 1, 4, label));
        }
        out
    }
}
