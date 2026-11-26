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
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let lines = lines(content);
        let mut out = Vec::new();
        let use_client = jre!(r#"['"]use client['"]"#).is_match(content);
        let env_file = jre!(r"\.env").is_match(file_path);
        for (i, line) in lines.iter().enumerate() {
            if jre!(r"NEXT_PUBLIC_.*(SECRET|KEY|TOKEN|PASSWORD|CREDENTIAL)", "i").is_match(line) {
                out.push(hit_win(
                    "env-exposure",
                    &lines,
                    i,
                    1,
                    2,
                    "NEXT_PUBLIC_ variable with secret-like name",
                ));
            }
            if jre!(r"process\.env\.\w*(SECRET|KEY|TOKEN|PASSWORD|CREDENTIAL|PRIVATE)", "i")
                .is_match(line)
                && use_client
            {
                out.push(hit_win(
                    "env-exposure",
                    &lines,
                    i,
                    1,
                    2,
                    "Secret env var accessed in 'use client' component",
                ));
            }
            if env_file
                && jre!(r"^[A-Z_]+=.{8,}").is_match(line)
                && !jre!(r"^#").is_match(line)
                && !jre!(r"<|placeholder|example|xxx", "i").is_match(line)
                && jre!(r"(SECRET|KEY|TOKEN|PASSWORD|CREDENTIAL|PRIVATE)", "i").is_match(line)
            {
                out.push(CandidateMatch::new(
                    "env-exposure",
                    &[line_no(i)],
                    (*line).to_owned(),
                    "Secret value in committed .env file",
                ));
            }
        }
        out
    }
}
