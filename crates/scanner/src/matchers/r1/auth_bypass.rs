// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/auth-bypass.ts`.
// generated

use crate::prelude::*;

pub struct AuthBypass;

impl Matcher for AuthBypass {
    fn slug(&self) -> &str {
        "auth-bypass"
    }

    fn description(&self) -> &str {
        "Auth checks, middleware guards, session validation that may be bypassable"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "if (isAdmin === true) { grant(); }",
            "user.isAdmin == req.body.isAdmin",
            "// skip auth in development",
            "const bypassAuth = true;",
            "if (!session) return null;",
            "if ( session ) { /* ok */ }",
            "await verifyToken(token);",
            "const ok = verifyJWT(t);",
            "verifySession(req);",
            "verifyAuth(headers);",
            "app.use(authMiddleware);",
            "const middlewareAuth = compose(...);",
            "const t = req.headers[\"authorization\"];",
            "req.headers['authorization']",
        ]
    }

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        regex_matcher(
            "auth-bypass",
            &[
                (jre!(r"isAdmin\s*[=!]==?\s*(true|false|req\.)"), "admin check comparison"),
                (
                    jre!(r"auth.{0,30}skip|skip.{0,30}auth|bypass.{0,30}auth", "i"),
                    "auth skip/bypass",
                ),
                (jre!(r"if\s*\(\s*!?\s*session\s*\)"), "session null check"),
                (jre!(r"verify(Token|JWT|Session|Auth)\s*\("), "auth verification call"),
                (jre!(r"middleware.{0,30}auth|auth.{0,30}middleware", "i"), "auth middleware"),
                (jre!(r#"req\.headers\[['"]authorization['"]\]"#), "authorization header access"),
            ],
            content,
        )
    }
}
