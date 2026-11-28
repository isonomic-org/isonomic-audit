// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/secrets-exposure.ts`.

use crate::prelude::*;

pub struct SecretsExposure;

impl Matcher for SecretsExposure {
    fn slug(&self) -> &str {
        "secrets-exposure"
    }

    fn description(&self) -> &str {
        "Hardcoded API keys, tokens, passwords, and secrets"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx,json,yaml,yml,env,conf,cfg}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const stripe = \"sk_live_\" + \"REDACTEDxxxxxxxxxxxxxxxx\";",
            "const k = \"AIza\" + \"REDACTEDxxxxxxxxxxxxxxxxxxxxxxxxxxx\";",
            "const tok = \"ghp_\" + \"REDACTEDxxxxxxxxxxxxxxxxxxxxxxxxxxxx\";",
            "const id = \"AKIA\" + \"REDACTED1234567\";",
            "const password = \"supersecret\" + \"Password123!\";",
            "api_key = \"REDACTED\" + \"REDACTEDredacted\"",
            "const h = \"deadbeefdeadbeefdeadbeefdeadbeef\" + \"deadbeefdeadbeefdeadbeefdeadbeef\";",
            "headers: { Authorization: \"Bearer \" + \"REDACTEDxxxxxxxxxxxxxxxxxxxxx\" }",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec|fixture|mock)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        if jre!(r"__(tests|mocks|fixtures)__", "i").is_match(file_path) {
            return Vec::new();
        }
        line_matcher(
            "secrets-exposure",
            &[
                (
                    &|l: &str| jre!(r#"['"]sk[-_]live[-_][a-zA-Z0-9]{20,}['"]"#).is_match(l),
                    "Stripe secret key",
                ),
                (&|l: &str| jre!(r#"['"]AIza[a-zA-Z0-9_-]{35}['"]"#).is_match(l), "Google API key"),
                (
                    &|l: &str| jre!(r#"['"]ghp_[a-zA-Z0-9]{36}['"]"#).is_match(l),
                    "GitHub personal access token",
                ),
                (&|l: &str| jre!(r#"['"]AKIA[A-Z0-9]{16}['"]"#).is_match(l), "AWS access key ID"),
                (
                    &|l: &str| jre!(r#"['"][a-f0-9]{64}['"]"#).is_match(l),
                    "potential 256-bit hex secret",
                ),
                (
                    &|l: &str| jre!(r"Bearer\s+[a-zA-Z0-9._-]{20,}").is_match(l),
                    "hardcoded Bearer token",
                ),
                (
                    &|l: &str| {
                        jre!(r#"['"]sk[-_]live[-_]['"]\s*\+\s*['"][A-Za-z0-9_]{16,}['"]"#)
                            .is_match(l)
                    },
                    "Stripe secret key (string-split — likely hardcoded)",
                ),
                (
                    &|l: &str| {
                        jre!(r#"['"]AIza['"]\s*\+\s*['"][A-Za-z0-9_-]{20,}['"]"#).is_match(l)
                    },
                    "Google API key (string-split — likely hardcoded)",
                ),
                (
                    &|l: &str| jre!(r#"['"]ghp_['"]\s*\+\s*['"][A-Za-z0-9]{20,}['"]"#).is_match(l),
                    "GitHub personal access token (string-split — likely hardcoded)",
                ),
                (
                    &|l: &str| jre!(r#"['"]AKIA['"]\s*\+\s*['"][A-Za-z0-9_]{10,}['"]"#).is_match(l),
                    "AWS access key ID (string-split — likely hardcoded)",
                ),
                (
                    &|l: &str| {
                        jre!(r#"['"]Bearer\s*['"]\s*\+\s*['"][A-Za-z0-9._-]{16,}['"]"#).is_match(l)
                    },
                    "hardcoded Bearer token (string-split — likely hardcoded)",
                ),
                (
                    &|l: &str| {
                        jre!(r#"['"][a-f0-9]{32,}['"]\s*\+\s*['"][a-f0-9]{16,}['"]"#).is_match(l)
                    },
                    "long hex secret (string-split — likely hardcoded)",
                ),
                (
                    &|l: &str| {
                        jre!(r#"['"](?:supersecret|secret|password|passwd|api[_-]?key|api[_-]?secret|token|REDACTED)['"]\s*\+\s*['"][^'"]{6,}['"]"#, "i").is_match(l)
                    },
                    "credential prefix concatenated with body — likely hardcoded",
                ),
                (&hardcoded_credential, "hardcoded credential"),
            ],
            content,
        )
    }
}

/// R1: `(password|...)\s*[:=]\s*['"][^'"]{8,}['"](?!\s*[;,]\s*\/\/)`.
/// For each start where the pattern matches, the closing quote is fixed
/// (the value cannot contain quotes), so the look-ahead is checked on the
/// text after that one match end.
fn hardcoded_credential(line: &str) -> bool {
    let body =
        jre!(r#"(password|passwd|secret|api_key|apikey|api[-_]secret)\s*[:=]\s*['"][^'"]{8,}['"]"#);
    if !body.is_match(line) {
        return false;
    }
    let anchored = jre!(
        r#"^(?:password|passwd|secret|api_key|apikey|api[-_]secret)\s*[:=]\s*['"][^'"]{8,}['"]"#
    );
    let comment = jre!(r"^\s*[;,]\s*\/\/");
    line.char_indices().any(|(s, _)| {
        anchored.find(&line[s..]).is_some_and(|m| !comment.is_match(&line[s + m.end()..]))
    })
}
