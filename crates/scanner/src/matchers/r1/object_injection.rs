// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/object-injection.ts`.
// generated

use crate::prelude::*;

pub struct ObjectInjection;

impl Matcher for ObjectInjection {
    fn slug(&self) -> &str {
        "object-injection"
    }

    fn description(&self) -> &str {
        "Prototype pollution via Object.assign/merge/defaults with user input"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const merged = Object.assign({}, req.body);",
            "Object.assign({ }, params, defaults);",
            "const out = _.merge({}, defaults, req.body);",
            "lodash.merge(target, source);",
            "import { merge } from \"lodash/merge\";\nconst out = lodash.merge(target, userInput);",
            "deepMerge(target, payload);",
            "_.defaultsDeep(opts, userOpts);",
            "defaultsDeep(target, source);",
            "obj[req.query] = \"value\";",
            "body[userKey] = req.params.id;",
            "params[someKey] = 1;",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "object-injection",
            &[
                (
                    jre!(r"Object\.assign\s*\(\s*\{\s*\}\s*,\s*(req|body|params|query)"),
                    "Object.assign from user input",
                ),
                (
                    jre!(r"lodash[\w./]{0,20}merge\s*\(|_\.merge\s*\(|deepMerge\s*\("),
                    "Deep merge (prototype pollution risk)",
                ),
                (
                    jre!(r"_\.defaultsDeep\s*\(|defaultsDeep\s*\("),
                    "defaultsDeep (prototype pollution)",
                ),
                (
                    jre!(r"\[req\.\w+\]|body\[[^\]]{0,80}\]\s*=|params\[[^\]]{0,80}\]\s*="),
                    "Dynamic property assignment from user input",
                ),
            ],
            content,
        )
    }
}
