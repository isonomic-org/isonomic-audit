// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/session-cookie-config.ts`.

use crate::prelude::*;

pub struct SessionCookieConfig;

impl Matcher for SessionCookieConfig {
    fn slug(&self) -> &str {
        "session-cookie-config"
    }

    fn description(&self) -> &str {
        "Session/auth cookie configuration — verify httpOnly + sameSite + secure"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "import { cookies } from \"next/headers\";\ncookies().set(\"session\", token, { httpOnly: true });",
            "import { cookies } from \"next/headers\";\ncookies().set({ name: \"auth\", value: token });",
            "import session from \"iron-session\";\nres.cookie(\"auth\", token, { secure: true });",
            "import { betterAuth } from \"better-auth\";\nresponse.cookie(\"session\", token);",
            "import NextAuth from \"next-auth\";\nconst auth = new NextAuth({ providers: [] });",
            "import { Lucia } from \"lucia\";\nconst lucia = new Lucia(adapter, {\n  sessionCookie: { attributes: { secure: true } },\n});",
            "import { betterAuth } from \"better-auth\";\nexport const auth = betterAuth({\n  cookieOptions: { secure: true, httpOnly: true },\n});",
            "import session from \"iron-session\";\nconst ironOptions = { cookieName: \"session\", password: \"x\" };",
            "import { ironSession } from \"iron-session/express\";\nironSession({ cookieName: \"session\", password: \"x\" });",
            "import { cookies } from \"next/headers\";\nres.setHeader(\"Set-Cookie\", `session=${token}; HttpOnly`);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const HAS_AUTH_LIB =       /\bfrom\s+["'
        let _ = (content, file_path);
        Vec::new()
    }
}
