// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/swift-vapor-route.ts`.
// generated

use crate::prelude::*;

pub struct SwiftVaporRoute;

impl Matcher for SwiftVaporRoute {
    fn slug(&self) -> &str {
        "swift-vapor-route"
    }

    fn description(&self) -> &str {
        "Swift Vapor route registrations (gated on Vapor)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.swift"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["vapor"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "app.get(\"hello\") { req in return \"hi\" }",
            "app.post(\"users\") { req async throws -> User in }",
            "app.put(\"users\", \":id\") { req in }",
            "app.patch(\"users\", \":id\") { req in }",
            "app.delete(\"users\", \":id\") { req in }",
            "app.on(.POST, \"upload\", body: .stream) { req in }",
            "let protected = app.grouped(User.guardMiddleware())",
            "let secured = routes.grouped(Token.authenticator())",
            "let id = req.parameters.get(\"id\")",
            "let q = try req.query.decode(Search.self)",
            "let body = try req.content.decode(User.self)",
            "let user = try req.auth.require(User.self)",
            "let auth = req.headers.bearerAuthorization",
            "final class UserController: RouteCollection {}",
            "class AdminController : RouteCollection {",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(Tests|tests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "swift-vapor-route",
            &[
                (
                    jre!(r"\bapp\.(?:get|post|put|patch|delete|on)\s*\("),
                    "app.<verb>('/path') registration",
                ),
                (
                    jre!(r"\bgrouped\s*\(\s*\w+\.[A-Za-z]+\(\)\s*\)"),
                    ".grouped(Middleware()) auth scope",
                ),
                (jre!(r"\breq\.(?:parameters|query|content|auth|headers)\b"), "req.* accessor"),
                (
                    jre!(r"\bclass\s+\w+Controller\s*:\s*RouteCollection\b"),
                    "RouteCollection conformance",
                ),
            ],
            content,
        )
    }
}
