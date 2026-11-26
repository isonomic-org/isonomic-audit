// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/secret-in-log.ts`.

use crate::prelude::*;

pub struct SecretInLog;

impl Matcher for SecretInLog {
    fn slug(&self) -> &str {
        "secret-in-log"
    }

    fn description(&self) -> &str {
        "Credentials or tokens appearing in log statements or error messages returned to callers"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "console.log(\"token\", token);",
            "console.error(\"failed:\", apiKey);",
            "console.warn(\"auth\", refreshToken);",
            "console.info(\"got\", accessToken);",
            "logger.info({ secret });",
            "logger.error({ password });",
            "migrationsLogger.warn({ apiKey });",
            "log.debug({ credential });",
            "({ token, foo })",
            "({ secret: v })",
            "JSON.stringify({ token: t });",
            "throw new Error(\"token=\" + token);",
            "res.json({ token });",
            "res.send({ secret });",
            "return { error: \"missing token\" };",
            "return { message: \"credential rejected\" };",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
