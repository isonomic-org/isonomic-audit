// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/path-traversal.ts`.

use crate::prelude::*;

pub struct PathTraversal;

impl Matcher for PathTraversal {
    fn slug(&self) -> &str {
        "path-traversal"
    }

    fn description(&self) -> &str {
        "File system operations with user-controlled paths"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "readFile(req.body.path, cb);",
            "readFileSync(params.file);",
            "readFile(`${root}/${req.body.path}`);",
            "writeFile(req.body.target, data, cb);",
            "writeFileSync(`/data/${request.body.name}`, blob);",
            "path.join(root, req.body.subdir);",
            "path.resolve(base, params.dir);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "path-traversal",
            &[
                (
                    jre!(
                        r"readFile(Sync)?\s*\(\s*(req\.|request\.|params\.|query\.|body\.|parsed\.)"
                    ),
                    "readFile with request-derived path",
                ),
                (
                    jre!(r"readFile(Sync)?\s*\(\s*`[^`]*(req\.|request\.|params\.|query\.|body\.)"),
                    "readFile with request-derived interpolation",
                ),
                (
                    jre!(
                        r"writeFile(Sync)?\s*\(\s*(req\.|request\.|params\.|query\.|body\.|parsed\.)"
                    ),
                    "writeFile with request-derived path",
                ),
                (
                    jre!(
                        r"writeFile(Sync)?\s*\(\s*`[^`]*(req\.|request\.|params\.|query\.|body\.)"
                    ),
                    "writeFile with request-derived interpolation",
                ),
                (
                    jre!(
                        r"path\.join\s*\([^)]*\b(req\.|request\.|params\.|query\.|body\.|parsed\.)"
                    ),
                    "path.join with request-derived input",
                ),
                (
                    jre!(
                        r"path\.resolve\s*\([^)]*\b(req\.|request\.|params\.|query\.|body\.|parsed\.)"
                    ),
                    "path.resolve with request-derived input",
                ),
            ],
            content,
        )
    }
}
