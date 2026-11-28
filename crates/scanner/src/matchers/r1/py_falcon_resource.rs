// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-falcon-resource.ts`.
// generated

use crate::prelude::*;

pub struct PyFalconResource;

impl Matcher for PyFalconResource {
    fn slug(&self) -> &str {
        "py-falcon-resource"
    }

    fn description(&self) -> &str {
        "Falcon resource classes with on_<method> handlers (gated on Falcon)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["falcon"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "    def on_get(self, req, resp):",
            "    def on_post(self, req, resp):",
            "    def on_put(self, req, resp, id):",
            "    def on_delete(self, req, resp, id):",
            "    def on_patch(self, req, resp):",
            "app = falcon.App()",
            "api = falcon.API()",
            "app.add_route(\"/users\", UserResource())",
            "name = req.params.get(\"name\")",
            "data = req.media",
            "q = req.get_param(\"q\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?|migrations)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-falcon-resource",
            &[
                (
                    jre!(
                        r"^\s*def\s+on_(get|post|put|patch|delete|head|options)\s*\(\s*self\b",
                        "m"
                    ),
                    "on_<method>(self, req, resp) handler",
                ),
                (jre!(r"\bfalcon\.App\s*\(|\bfalcon\.API\s*\("), "falcon.App/API instance"),
                (jre!(r#"\.add_route\s*\(\s*['"][^'"]+['"]"#), "app.add_route() registration"),
                (jre!(r"\breq\.(?:params|media|context|get_param)\b"), "req.* accessor"),
            ],
            content,
        )
    }
}
