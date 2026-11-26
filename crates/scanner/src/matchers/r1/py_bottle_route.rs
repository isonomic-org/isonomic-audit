// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-bottle-route.ts`.
// generated

use crate::prelude::*;

pub struct PyBottleRoute;

impl Matcher for PyBottleRoute {
    fn slug(&self) -> &str {
        "py-bottle-route"
    }

    fn description(&self) -> &str {
        "Bottle route decorators (gated on Bottle)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["bottle"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "@route(\"/\")",
            "@get(\"/users\")",
            "@post('/login')",
            "@put(\"/items/<id>\")",
            "@delete(\"/items/<id>\")",
            "@patch(\"/items/<id>\")",
            "app = Bottle()",
            "name = request.query.get(\"name\")",
            "data = request.json",
            "f = request.forms.get(\"name\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?|migrations)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-bottle-route",
            &[
                (
                    jre!(r#"^\s*@(?:route|get|post|put|patch|delete)\s*\(\s*['"][^'"]+['"]"#, "m"),
                    "Bottle @route/@method decorator",
                ),
                (jre!(r"\bBottle\s*\(\s*\)"), "Bottle() instance"),
                (jre!(r"\brequest\.(?:query|forms|json|cookies)\b"), "request accessor"),
            ],
            content,
        )
    }
}
