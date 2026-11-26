// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-starlette-route.ts`.
// generated

use crate::prelude::*;

pub struct PyStarletteRoute;

impl Matcher for PyStarletteRoute {
    fn slug(&self) -> &str {
        "py-starlette-route"
    }

    fn description(&self) -> &str {
        "Starlette Route / Mount / WebSocketRoute declarations (gated on Starlette)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["starlette"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "    Route(\"/users\", endpoint=user_list),",
            "    Route('/items/{id}', items, methods=[\"GET\"]),",
            "    Mount(\"/static\", app=StaticFiles(directory=\"static\")),",
            "    Mount('/api', routes=api_routes),",
            "    WebSocketRoute(\"/ws\", endpoint=ws_endpoint),",
            "app.add_middleware(AuthenticationMiddleware, backend=BasicAuthBackend())",
            "from starlette.middleware.authentication import AuthenticationMiddleware",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?|migrations)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-starlette-route",
            &[
                (jre!(r#"\bRoute\s*\(\s*['"][^'"]+['"]\s*,"#), "Route('/path', endpoint)"),
                (jre!(r#"\bMount\s*\(\s*['"][^'"]+['"]\s*,"#), "Mount('/sub', app)"),
                (jre!(r"\bWebSocketRoute\s*\("), "WebSocketRoute declaration"),
                (jre!(r"\bAuthenticationMiddleware\b"), "AuthenticationMiddleware wiring"),
            ],
            content,
        )
    }
}
