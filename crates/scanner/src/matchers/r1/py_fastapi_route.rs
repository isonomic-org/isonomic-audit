// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-fastapi-route.ts`.
// generated

use crate::prelude::*;

pub struct PyFastapiRoute;

impl Matcher for PyFastapiRoute {
    fn slug(&self) -> &str {
        "py-fastapi-route"
    }

    fn description(&self) -> &str {
        "FastAPI route handlers — entry points (gated on FastAPI)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["fastapi"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "@app.get(\"/users\")",
            "@router.post(\"/items\", response_model=Item)",
            "@api.put(\"/things/{id}\")",
            "@app.delete(\"/users/{user_id}\")",
            "   @router.patch(\"/x\")",
            "@app.websocket(\"/ws\")",
            "router = APIRouter(prefix=\"/v1\")",
            "def read_user(user_id: int, current = Depends(get_current_user)):",
            "def admin(current_user = Security(get_current_active_user, scopes=[\"admin\"])):",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?|migrations)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-fastapi-route",
            &[
                (
                    jre!(
                        r"^\s*@(?:app|router|api)\.(?:get|post|put|patch|delete|options|head|websocket)\s*\(",
                        "m"
                    ),
                    "FastAPI route decorator",
                ),
                (jre!(r"\bAPIRouter\s*\("), "APIRouter() factory"),
                (jre!(r"=\s*Depends\s*\("), "Depends(...) dependency (auth gate when wired up)"),
                (jre!(r"\bSecurity\s*\("), "Security(...) — auth dependency"),
            ],
            content,
        )
    }
}
