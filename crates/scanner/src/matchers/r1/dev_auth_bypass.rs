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
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let patterns = [
            (
                jre!(r"\/auth\/dev|\/api\/dev|\/dev\/login|\/test\/auth"),
                "Dev/test auth endpoint — may be reachable in production",
            ),
            (
                jre!(
                    r"NODE_ENV.{0,40}(?:development|test).{0,80}(?:skip|bypass|disable|return|mock).{0,40}auth",
                    "i"
                ),
                "Auth skipped in development/test — check production guard",
            ),
            (
                jre!(r"(?:skip|bypass|disable|mock).{0,40}auth.{0,80}NODE_ENV", "i"),
                "Auth bypass gated by NODE_ENV — check production guard",
            ),
            (
                jre!(r"if\s*\(\s*(?:!?\s*)?(?:isDev|isTest|isLocal|IS_DEV|IS_TEST)"),
                "Auth conditional on isDev/isTest flag — fails open risk",
            ),
            (
                jre!(r"test[_-]?(?:token|bearer|api[_-]?key|secret)", "i"),
                "Test token/secret reference — may be accepted in production",
            ),
            (
                jre!(r"mock[_-]?(?:session|user|auth)|auto[_-]?login|fake[_-]?auth", "i"),
                "Mock session/auth pattern — check production guard",
            ),
        ];
        let lines = lines(content);
        let mut out = Vec::new();
        for (re, label) in patterns {
            for (i, line) in lines.iter().enumerate() {
                if re.is_match(line) {
                    let t = js_trim(line);
                    if t.starts_with("//") || t.starts_with('*') {
                        continue;
                    }
                    out.push(hit("dev-auth-bypass", &lines, i, label));
                }
            }
        }
        out
    }
}
