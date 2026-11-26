// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/dev-auth-bypass.ts`.

use crate::prelude::*;

pub struct DevAuthBypass;

impl Matcher for DevAuthBypass {
    fn slug(&self) -> &str {
        "dev-auth-bypass"
    }

    fn description(&self) -> &str {
        "Development auth bypasses — dev endpoints, NODE_ENV guards, test tokens in production"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "app.post(\"/auth/dev\", (req, res) => {\n  res.json({ token: \"dev-token\" });\n});",
            "router.get(\"/dev/login\", handler);",
            "app.post(\"/test/auth/login\", handler);",
            "if (NODE_ENV === \"development\") return skipAuthMiddleware();",
            "if (NODE_ENV === \"test\") return mockAuthResponse();",
            "function shouldBypassAuth() { return skipAuthHandler() && NODE_ENV; }",
            "if (isDev) {\n  ctx.user = { id: 1, role: \"admin\" };\n}",
            "if (IS_TEST) return adminUser;",
            "const token = headers.get(\"test-token\") || \"\";",
            "if (apiKey === \"test_api_key_12345\") return ok();",
            "const session = createMockSession({ userId: 1 });",
            "await autoLogin(req);",
            "useFakeAuth(req);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
