// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/oauth-flow.ts`.

use crate::prelude::*;

pub struct OauthFlow;

impl Matcher for OauthFlow {
    fn slug(&self) -> &str {
        "oauth-flow"
    }

    fn description(&self) -> &str {
        "OAuth authorize/callback endpoints and token-bearing redirects"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/oauth/**/*.{ts,tsx}",
            "**/auth/**/*.{ts,tsx}",
            "**/callback/**/*.{ts,tsx}",
            "**/app/api/**/*.{ts,tsx}",
            "**/api/**/*.{ts,tsx}",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const redirect_uri = req.query.redirect_uri;",
            "params.append(\"redirect_uri\", url);",
            "body.set(\"grant_type\", \"authorization_code\");",
            "const grantType = \"authorization_code\";",
            "params.set(\"code_verifier\", verifier);",
            "const code_challenge = sha256(code_verifier);",
            "const u = \"https://idp/cb?state=\" + s + \"&redirect=\" + r;",
            "// redirect handler with state= param parsing",
            "const url = \"https://app/cb?code=\" + c;",
            "if (qs.includes(\"&code=\")) handle();",
            "// access_token in redirect URL",
            "// access_token returned via callback URL token=",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let is_oauth_path = jre!(r"oauth|callback|authorize", "i").is_match(file_path);
        let has_oauth_code =
            jre!(r"redirect_uri|authorization_code|code_verifier|state=|code=|access_token")
                .is_match(content);
        if !is_oauth_path && !has_oauth_code {
            return Vec::new();
        }
        regex_matcher(
            "oauth-flow",
            &[
                (jre!(r"redirect_uri"), "OAuth redirect_uri handling"),
                (jre!(r"authorization_code|grant_type"), "OAuth authorization code flow"),
                (jre!(r"code_verifier|code_challenge"), "PKCE flow"),
                (jre!(r"state=.{0,80}redirect|redirect.{0,80}state="), "OAuth state + redirect"),
                (jre!(r"\?code=|&code="), "Authorization code in URL"),
                (
                    jre!(r"access_token.{0,80}redirect|redirect.{0,80}access_token"),
                    "Token in redirect URL",
                ),
                (jre!(r"callback.{0,80}token|token.{0,80}callback"), "Token in callback"),
            ],
            content,
        )
    }
}
