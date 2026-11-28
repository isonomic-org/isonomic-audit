// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-sanic-route.ts`.
// generated

use crate::prelude::*;

pub struct PySanicRoute;

impl Matcher for PySanicRoute {
    fn slug(&self) -> &str {
        "py-sanic-route"
    }

    fn description(&self) -> &str {
        "Sanic route handlers and Blueprints (gated on Sanic)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["sanic"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "@app.route(\"/\")",
            "@bp.route(\"/items\", methods=[\"GET\", \"POST\"])",
            "@blueprint.route(\"/x\")",
            "@app.get(\"/health\")",
            "@app.post('/login')",
            "@bp.put(\"/items/<id:int>\")",
            "@app.websocket(\"/ws\")",
            "app = Sanic(\"my-app\")",
            "data = request.json",
            "name = request.args.get(\"name\")",
            "f = request.files.get(\"upload\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?|migrations)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-sanic-route",
            &[
                (
                    jre!(r"^\s*@(?:app|bp|blueprint)\.route\s*\(", "m"),
                    "Sanic @app.route / @bp.route",
                ),
                (
                    jre!(
                        r"^\s*@(?:app|bp)\.(?:get|post|put|patch|delete|head|options|websocket)\s*\(",
                        "m"
                    ),
                    "Sanic method-shortcut decorator",
                ),
                (jre!(r#"\bSanic\s*\(\s*['"][^'"]*['"]\s*\)"#), "Sanic() instance"),
                (jre!(r"\brequest\.(?:args|json|form|files|headers)\b"), "request accessor"),
            ],
            content,
        )
    }
}
