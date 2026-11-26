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
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let has_auth = jre!(
            r#"\bfrom\s+["'](?:better-auth|next-auth|@auth\/core|iron-session|lucia|@lucia-auth|@clerk\/(?:nextjs|backend))[^"']*["']|\bcookies\(\)\s*\.\s*set\s*\(|\bres\.\s*setHeader\s*\(\s*["']Set-Cookie"#,
            "i"
        );
        if !has_auth.is_match(content) {
            return Vec::new();
        }
        let patterns = [
            (
                jre!(r"\bcookies\(\)\s*\.\s*set\s*\("),
                "next/headers cookies().set() — verify cookie options",
            ),
            (
                jre!(r"\bres\.\s*cookie\s*\(|\bresponse\.\s*cookie\s*\("),
                "res.cookie() — verify httpOnly+secure+sameSite",
            ),
            (
                jre!(r"\bnew\s+(?:NextAuth|BetterAuth|Lucia)\s*\("),
                "Auth library construction — review cookie config",
            ),
            (
                jre!(r"\bsessionCookie\s*:\s*\{|\bcookieOptions\s*:\s*\{|\bcookies\s*:\s*\{"),
                "Cookie options block",
            ),
            (jre!(r"\bironOptions\s*=\s*\{|\bironSession\s*\("), "iron-session config"),
            (
                jre!(r#"\bsetHeader\s*\(\s*["']Set-Cookie["']"#),
                "Raw Set-Cookie header — verify flags",
            ),
        ];
        first_per_line("session-cookie-config", &patterns, content, 1, 8)
    }
}
