// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/go-ssrf.ts`.
// generated

use crate::prelude::*;

pub struct GoSsrf;

impl Matcher for GoSsrf {
    fn slug(&self) -> &str {
        "go-ssrf"
    }

    fn description(&self) -> &str {
        "Go HTTP requests with string-concatenated or formatted URLs — SSRF risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["go"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "resp, err := http.Get(baseURL + path)",
            "resp, err := http.Post(host + \"/api\", \"application/json\", body)",
            "resp, err := http.Head(\"https://\" + target)",
            "req, err := http.NewRequest(\"GET\", fmt.Sprintf(\"https://%s/api\", host), nil)",
            "req, err := http.NewRequest(\"POST\", baseURL + path, body)",
            "u, err := url.Parse(scheme + \"://\" + host)",
            "endpoint := fmt.Sprintf(\"https://api.example.com/users/%s\", userID)",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "go-ssrf",
            &[
                (jre!(r"http\.(Get|Post|Head)\s*\(.*\+"), "http.Get/Post with string concat URL"),
                (
                    jre!(r"http\.NewRequest\s*\(.*fmt\.Sprintf"),
                    "http.NewRequest with formatted URL",
                ),
                (jre!(r"http\.NewRequest\s*\(.*\+"), "http.NewRequest with concatenated URL"),
                (jre!(r"url\.Parse\s*\(.*\+"), "url.Parse with concatenated string"),
                (jre!(r#"fmt\.Sprintf\s*\(\s*"https?:\/\/"#), "URL built via fmt.Sprintf"),
            ],
            content,
        )
    }
}
