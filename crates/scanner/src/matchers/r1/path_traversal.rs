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
        // PORT-PENDING: statement const _userInputPattern =       /req\.|r
        let _ = (content, file_path);
        Vec::new()
    }
}
