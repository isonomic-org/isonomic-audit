// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/secret-in-fallback.ts`.
// generated

use crate::prelude::*;

pub struct SecretInFallback;

impl Matcher for SecretInFallback {
    fn slug(&self) -> &str {
        "secret-in-fallback"
    }

    fn description(&self) -> &str {
        "Environment variable secrets with hardcoded fallback values — bypass when env unset"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const s = process.env.JWT_SECRET ?? \"dev-secret\";",
            "const t = process.env.API_TOKEN ?? \"fallback\";",
            "const k = process.env.STRIPE_KEY ?? \"sk_test\";",
            "const p = process.env.DB_PASSWORD ?? \"changeme\";",
            "const a = process.env.AUTH_CREDENTIAL ?? \"open\";",
            "const s = process.env.HMAC_SECRET || \"default\";",
            "const t = process.env.GITHUB_TOKEN || \"ghp_fallback\";",
            "const k = process.env.PRIVATE_KEY || \"----\";",
            "local s = os.getenv(\"API_SECRET\") or \"dev\"",
            "local t = os.getenv(\"HMAC_TOKEN\") or \"fallback\"",
            "local k = os.getenv(\"OAUTH_KEY\") or \"stub\"",
            "local p = os.getenv(\"DB_PASSWORD\") or \"changeme\"",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "secret-in-fallback",
            &[
                (
                    jre!(
                        r#"process\.env\.\w*(SECRET|TOKEN|KEY|PASSWORD|CREDENTIAL|AUTH)\w*\s*\?\?\s*['"][^'"]*['"]"#
                    ),
                    "Secret env var with ?? fallback",
                ),
                (
                    jre!(
                        r#"process\.env\.\w*(SECRET|TOKEN|KEY|PASSWORD|CREDENTIAL|AUTH)\w*\s*\|\|\s*['"][^'"]*['"]"#
                    ),
                    "Secret env var with || fallback",
                ),
                (
                    jre!(r#"os\.getenv\s*\(\s*["']\w*(SECRET|TOKEN|KEY|PASSWORD).*\)\s*or\s+["']"#),
                    "Lua env var with 'or' fallback",
                ),
            ],
            content,
        )
    }
}
