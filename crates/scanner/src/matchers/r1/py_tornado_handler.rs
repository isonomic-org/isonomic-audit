// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-tornado-handler.ts`.
// generated

use crate::prelude::*;

pub struct PyTornadoHandler;

impl Matcher for PyTornadoHandler {
    fn slug(&self) -> &str {
        "py-tornado-handler"
    }

    fn description(&self) -> &str {
        "Tornado RequestHandler subclasses and routing (gated on Tornado)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["tornado"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "class MainHandler(RequestHandler):",
            "class UserHandler(tornado.web.RequestHandler):",
            "    def get(self, user_id):",
            "    def post(self):",
            "    def put(self, id):",
            "    def delete(self, id):",
            "app = Application([(r\"/\", MainHandler), (r\"/users/(.*)\", UserHandler)])",
            "    @tornado.web.authenticated",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?|migrations)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-tornado-handler",
            &[
                (
                    jre!(r"^class\s+\w+\s*\(\s*(?:tornado\.web\.)?RequestHandler\s*\)", "m"),
                    "RequestHandler subclass",
                ),
                (
                    jre!(r"^\s*def\s+(get|post|put|patch|delete|head|options)\s*\(\s*self\b", "m"),
                    "method handler",
                ),
                (jre!(r"Application\s*\(\s*\["), "Application([(...handler...)])"),
                (jre!(r"@tornado\.web\.authenticated\b"), "@authenticated decorator"),
            ],
            content,
        )
    }
}
