// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-server-action.ts`.

use crate::prelude::*;

pub struct JsNextjsServerAction;

impl Matcher for JsNextjsServerAction {
    fn slug(&self) -> &str {
        "server-action"
    }

    fn description(&self) -> &str {
        "Next.js Server Actions — every export is a publicly callable POST endpoint"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/app/**/actions.{ts,tsx}",
            "**/app/**/*action*.{ts,tsx}",
            "**/**/actions/**/*.{ts,tsx}",
            "**/components/**/*.{ts,tsx}",
            "**/lib/**/*.{ts,tsx}",
            "**/src/**/*.{ts,tsx}",
        ]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "\"use server\";\nexport async function createPost(title: string) { return { title } }",
            "'use server'\nexport function deleteRecord(id) { return id }",
            "\"use server\";\nexport const updateUser = async (data) => ({ ok: true })",
            "'use server'\nexport let saveDraft = (input) => input",
            "export async function archiveItem(id) {\n  \"use server\";\n  return id\n}",
            "export const submitForm = async (data) => {\n  'use server'\n  return data\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path)
            || jre!(r"content\/|docs\/|\.mdx?$", "i").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let lines = lines(content);
        let has_file_directive = jre!(r#"^['"]use server['"]"#).is_match(js_trim(content));
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let exported_fn = jre!(r"export\s+(async\s+)?function\s+\w+").is_match(line);
            let exported_const =
                jre!(r"export\s+(const|let)\s+\w+\s*=\s*(async\s+)?\(").is_match(line);
            if !exported_fn && !exported_const {
                continue;
            }
            let inline =
                i + 1 < lines.len() && jre!(r#"['"]use server['"]"#).is_match(lines[i + 1]);
            if !has_file_directive && !inline {
                continue;
            }
            let i = i as isize;
            out.push(CandidateMatch::new(
                "server-action",
                &[line_no(i as usize)],
                join_range(&lines, (i - 1).max(0), i + 4),
                if inline {
                    "Server Action (inline 'use server') — publicly callable POST endpoint"
                } else {
                    "Server Action (file-level 'use server') — publicly callable POST endpoint"
                },
            ));
        }
        out
    }
}
