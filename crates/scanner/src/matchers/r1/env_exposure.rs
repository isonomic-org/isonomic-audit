// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/env-exposure.ts`.

use crate::prelude::*;

pub struct EnvExposure;

impl Matcher for EnvExposure {
    fn slug(&self) -> &str {
        "env-exposure"
    }

    fn description(&self) -> &str {
        "Environment variable patterns that may expose secrets to clients"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}", "**/.env", "**/.env.*", "**/next.config.*"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const k = process.env.NEXT_PUBLIC_API_SECRET;",
            "const t = process.env.NEXT_PUBLIC_AUTH_TOKEN;",
            "const p = process.env.NEXT_PUBLIC_USER_PASSWORD;",
            "const c = process.env.NEXT_PUBLIC_OAUTH_CREDENTIAL;",
            "const k = process.env.NEXT_PUBLIC_STRIPE_KEY;",
            "\"use client\";\nconst s = process.env.API_SECRET;",
            "'use client';\nconst k = process.env.PRIVATE_KEY;",
            "\"use client\";\nconst t = process.env.AUTH_TOKEN;",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
