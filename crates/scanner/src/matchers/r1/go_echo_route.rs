// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/go-echo-route.ts`.
// generated

use crate::prelude::*;

pub struct GoEchoRoute;

impl Matcher for GoEchoRoute {
    fn slug(&self) -> &str {
        "go-echo-route"
    }

    fn description(&self) -> &str {
        "Echo (labstack) route registrations (gated on Echo)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["echo"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "e := echo.New()",
            "e.GET(\"/users\", listUsers)",
            "app.POST(\"/login\", login)",
            "server.PUT(\"/items/:id\", update)",
            "g.PATCH(\"/profile\", patch)",
            "e.DELETE(\"/items/:id\", delete)",
            "e.Any(\"/proxy\", proxy)",
            "e.Match([]string{\"GET\", \"POST\"}, \"/legacy\", legacy)",
            "api := e.Group(\"/api\")",
            "id := c.Param(\"id\")",
            "q := c.QueryParam(\"q\")",
            "name := c.FormValue(\"name\")",
            "if err := c.Bind(&u); err != nil {}",
            "req := c.Request()",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "go-echo-route",
            &[
                (
                    jre!(r"\b(?:e|app|server|g)\.(?:GET|POST|PUT|PATCH|DELETE|Any|Match)\s*\("),
                    "Echo method registration",
                ),
                (jre!(r"\b(?:e|app|server)\.Group\s*\("), "Echo .Group (auth scope)"),
                (jre!(r"\becho\.New\s*\(\s*\)"), "echo.New() init"),
                (
                    jre!(r"\bc\.(?:Param|QueryParam|FormValue|Bind|Request)\b"),
                    "Request accessor (untrusted input)",
                ),
            ],
            content,
        )
    }
}
