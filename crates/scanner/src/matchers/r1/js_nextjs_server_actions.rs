// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-server-actions.ts`.

use crate::prelude::*;

pub struct JsNextjsServerActions;

impl Matcher for JsNextjsServerActions {
    fn slug(&self) -> &str {
        "all-server-actions"
    }

    fn description(&self) -> &str {
        "All \"use server\" exported functions — every export is a public POST endpoint (weak candidate)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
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
            "'use server'\nexport function deleteAccount(id) { return { id } }",
            "\"use server\";\nexport const updateProfile = async (data) => ({ ok: true })",
            "'use server'\nexport let fetchData = (q) => q",
            "export async function doThing(x) {\n  \"use server\";\n  return x\n}",
            "export const archiveItem = async (id) => {\n  'use server'\n  return id\n}",
            "\"use server\";\nexport async function getList() {\n  return []\n}\nexport function helper() {}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
            || jre!(r"content\/|docs\/|\.mdx?$", "i").is_match(file_path)
            || !jre!(r#"['"]use server['"]"#).is_match(content)
        {
            return Vec::new();
        }
        let directive = jre!(r#"['"]use server['"]"#);
        let has_file_directive = jre!(r#"^['"]use server['"]"#).is_match(js_trim(content));
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let is_export = jre!(r"export\s+(async\s+)?function\s+\w+").is_match(line)
                || jre!(r"export\s+(const|let)\s+\w+\s*=\s*(async\s+)?\(").is_match(line);
            if !is_export {
                continue;
            }
            let inline = i + 1 < lines.len() && directive.is_match(lines[i + 1]);
            let body = !inline
                && lines[(i + 1).min(lines.len())..(i + 6).min(lines.len())]
                    .iter()
                    .any(|l| directive.is_match(l));
            if !has_file_directive && !inline && !body {
                continue;
            }
            let name = jre!(r"(?:function|const|let)\s+(\w+)")
                .captures(line)
                .and_then(|c| c.get(1))
                .map_or("anonymous", |m| m.as_str());
            out.push(hit_win(
                "all-server-actions",
                &lines,
                i,
                1,
                4,
                &format!("Server Action export: {name} — public POST endpoint (weak candidate)"),
            ));
        }
        out
    }
}
