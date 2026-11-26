// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/process-env-access.ts`.

use crate::prelude::*;

pub struct ProcessEnvAccess;

impl Matcher for ProcessEnvAccess {
    fn slug(&self) -> &str {
        "process-env-access"
    }

    fn description(&self) -> &str {
        "Direct process.env access — check for fallbacks, leaks, and misuse"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}", "**/*.lua", "**/*.go"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const url = process.env.DATABASE_URL;",
            "const key = process.env.API_KEY ?? \"fallback\";",
            "if (process.env.NODE_ENV === \"development\") doStuff();",
            "const cfg = process.env[\"MY_VAR\"];",
            "const secret = process.env['SESSION_SECRET'];",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
