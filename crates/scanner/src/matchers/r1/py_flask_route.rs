// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-flask-route.ts`.
// generated

use crate::prelude::*;

pub struct PyFlaskRoute;

impl Matcher for PyFlaskRoute {
    fn slug(&self) -> &str {
        "py-flask-route"
    }

    fn description(&self) -> &str {
        "Flask route registrations — entry points (gated on Flask)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["flask"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "@app.route(\"/\")",
            "@bp.route(\"/items\", methods=[\"GET\", \"POST\"])",
            "@blueprint.route(\"/x\")",
            "@api.route(\"/v1/users\")",
            "@app.get(\"/health\")",
            "@app.post(\"/login\")",
            "@bp.put(\"/items/<int:id>\")",
            "bp = Blueprint(\"api\", __name__, url_prefix=\"/api\")",
            "return render_template_string(template, name=name)",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?|migrations)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-flask-route",
            &[
                (
                    jre!(r"^\s*@(?:app|bp|blueprint|api)\.route\s*\(", "m"),
                    "Flask @app.route / blueprint.route",
                ),
                (
                    jre!(r"^\s*@(?:app|bp)\.(?:get|post|put|patch|delete)\s*\(", "m"),
                    "Flask method-shortcut decorator",
                ),
                (jre!(r"\bBlueprint\s*\("), "Blueprint(...) registration"),
                (jre!(r"\brender_template_string\s*\("), "render_template_string (SSTI sink)"),
            ],
            content,
        )
    }
}
