// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/gcp-cloud-function.ts`.
// generated

use crate::prelude::*;

pub struct GcpCloudFunction;

impl Matcher for GcpCloudFunction {
    fn slug(&self) -> &str {
        "gcp-cloud-function"
    }

    fn description(&self) -> &str {
        "GCP Cloud Functions handlers (gated on gcp-cloud-functions)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs,cjs,py,go}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate = MatcherGate {
            tech: &["gcp-cloud-functions"],
            sentinel_files: &[],
            sentinel_contains: None,
        };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "functions.http('helloHttp', (req, res) => { res.send(\"hi\") })",
            "functions.http(\"api\", async (req, res) => { res.json({}) })",
            "functions.cloudEvent('myEvent', (event) => {})",
            "functions.cloudEvent(\"pubsubHandler\", handler)",
            "@functions_framework.http\ndef hello_http(request):\n    return \"Hello\"",
            "functions.HTTP(\"HelloHTTP\", helloHTTP)",
            "const auth = req.headers.authorization",
            "const t = req.get('Authorization')",
            "const t = req.get(\"Authorization\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        if jre!(r"node_modules").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "gcp-cloud-function",
            &[
                (
                    jre!(r#"\bfunctions\.http\s*\(\s*['"][^'"]+['"]\s*,"#),
                    "functions.http('name', handler) — HTTP function",
                ),
                (
                    jre!(r"\bfunctions\.cloudEvent\s*\("),
                    "functions.cloudEvent('name', handler) — event function",
                ),
                (
                    jre!(r"^\s*@functions_framework\.http\b", "m"),
                    "@functions_framework.http (Python)",
                ),
                (
                    jre!(r#"\bfunctions\.HTTP\s*\(\s*"[^"]+"\s*,"#),
                    "functions.HTTP() (Go) registration",
                ),
                (
                    jre!(r#"\breq\.(?:headers\.authorization|get\(['"]Authorization)"#),
                    "Authorization header use",
                ),
            ],
            content,
        )
    }
}
