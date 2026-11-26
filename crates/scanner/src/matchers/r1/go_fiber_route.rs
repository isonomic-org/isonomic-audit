// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/go-fiber-route.ts`.
// generated

use crate::prelude::*;

pub struct GoFiberRoute;

impl Matcher for GoFiberRoute {
    fn slug(&self) -> &str {
        "go-fiber-route"
    }

    fn description(&self) -> &str {
        "Fiber route registrations (gated on Fiber)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["fiber"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "app := fiber.New()",
            "app.Get(\"/users\", listUsers)",
            "api.Post(\"/login\", login)",
            "router.Put(\"/items/:id\", update)",
            "g.Patch(\"/profile\", patch)",
            "app.Delete(\"/items/:id\", deleteItem)",
            "app.All(\"/proxy\", proxy)",
            "v1 := app.Group(\"/v1\")",
            "q := c.Query(\"q\")",
            "id := c.Params(\"id\")",
            "if err := c.BodyParser(&u); err != nil {}",
            "body := c.Body()",
            "auth := c.Get(\"Authorization\")",
            "name := c.FormValue(\"name\")",
            "session := c.Cookies(\"session\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "go-fiber-route",
            &[
                (
                    jre!(r"\b(?:app|api|router|g)\.(?:Get|Post|Put|Patch|Delete|All)\s*\("),
                    "Fiber method registration",
                ),
                (jre!(r"\bfiber\.New\s*\("), "fiber.New() init"),
                (jre!(r"\.Group\s*\("), "Fiber .Group (auth scope)"),
                (
                    jre!(r"\bc\.(?:Query|Params|Body(?:Parser)?|Get|FormValue|Cookies)\b"),
                    "Request accessor (untrusted input)",
                ),
            ],
            content,
        )
    }
}
