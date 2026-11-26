// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/unsafe-deserialization.ts`.
// generated

use crate::prelude::*;

pub struct UnsafeDeserialization;

impl Matcher for UnsafeDeserialization {
    fn slug(&self) -> &str {
        "unsafe-deserialization"
    }

    fn description(&self) -> &str {
        "JSON.parse on user input without schema validation, or unsafe eval of parsed data"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const data = JSON.parse(req.body);",
            "const x = JSON.parse(request.body);",
            "const cfg = JSON.parse(body.config);",
            "const out = JSON.parse(params.payload);",
            "const filter = JSON.parse(query.filter);",
            "const payload = JSON.parse(await req.text());",
            "const data = JSON.parse(await request.text());",
            "eval(JSON.parse(input));",
            "const fn = new Function(JSON.parse(spec));",
            "const config = yaml.load(rawYaml);",
            "const cfg = safeLoad(input);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "unsafe-deserialization",
            &[
                (
                    jre!(r"JSON\.parse\s*\(\s*(req\.|request\.|body\.|params\.|query\.)"),
                    "JSON.parse of request input (verify schema validation)",
                ),
                (
                    jre!(r"JSON\.parse\s*\(\s*await\s+(req|request)\.text\(\)"),
                    "JSON.parse of raw request text",
                ),
                (jre!(r"eval\s*\(\s*JSON\.parse"), "eval of parsed JSON"),
                (jre!(r"new\s+Function\s*\(\s*JSON\.parse"), "new Function from parsed JSON"),
                (jre!(r"yaml\.load\s*\(|safeLoad\s*\("), "YAML deserialization (verify safe mode)"),
            ],
            content,
        )
    }
}
