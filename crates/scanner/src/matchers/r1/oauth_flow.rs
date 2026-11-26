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
        // PORT-PENDING: statement const isOAuthPath = /oauth|callback|auth
        let _ = (content, file_path);
        Vec::new()
    }
}
