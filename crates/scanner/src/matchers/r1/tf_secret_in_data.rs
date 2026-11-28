// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/tf-secret-in-data.ts`.

use crate::prelude::*;

pub struct TfSecretInData;

impl Matcher for TfSecretInData {
    fn slug(&self) -> &str {
        "tf-secret-in-data"
    }

    fn description(&self) -> &str {
        "kubernetes_secret resource with hardcoded plaintext value in data block"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.tf"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["terraform"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "resource \"kubernetes_secret\" \"db\" {\n  metadata { name = \"db\" }\n  data = {\n    password = \"supersecret-plaintext-value\"\n  }\n}",
            "resource \"kubernetes_secret_v1\" \"api\" {\n  metadata { name = \"api\" }\n  data = {\n    api_key = \"AKIAIOSFODNN7EXAMPLE\"\n  }\n}",
            "resource \"kubernetes_secret\" \"tokens\" {\n  metadata { name = \"tokens\" }\n  data = {\n    token = \"REDACTED-plaintext-token-value-goes-here\"\n  }\n}",
        ]
    }

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        let lines = lines(content);
        let mut hit_lines = Vec::new();
        let mut first = None;
        let (mut in_secret, mut in_data, mut depth) = (false, false, 0i32);
        for (i, line) in lines.iter().enumerate() {
            if jre!(r#"^\s*resource\s+"kubernetes_secret(?:_v1)?"\s+"#).is_match(line) {
                in_secret = true;
                depth = 0;
            }
            if !in_secret {
                continue;
            }
            for ch in line.chars() {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                    if depth == 0 {
                        in_secret = false;
                        in_data = false;
                    }
                }
            }
            if jre!(r"^\s*data\s*=?\s*\{").is_match(line) {
                in_data = true;
            }
            if in_data && depth <= 1 && jre!(r"^\s*\}").is_match(line) {
                in_data = false;
            }
            if !in_data {
                continue;
            }
            let Some(c) = jre!(r#"^\s*[\w-]+\s*=\s*"([^"]+)""#).captures(line) else { continue };
            let value = &c[1];
            if jre!(r"\$\{[^}]+\}").is_match(value)
                || value.encode_utf16().count() < 8
                || jre!(r"^(default|true|false|enabled|disabled|none|public|private)$", "i")
                    .is_match(value)
            {
                continue;
            }
            hit_lines.push(line_no(i));
            first.get_or_insert_with(|| around(&lines, i, 1, 2));
        }
        match first {
            Some(snippet) => vec![CandidateMatch::new(
                "tf-secret-in-data",
                &hit_lines,
                snippet,
                "kubernetes_secret.data with literal value",
            )],
            None => Vec::new(),
        }
    }
}
