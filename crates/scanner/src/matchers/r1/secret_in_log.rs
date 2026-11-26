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
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let secret_names = jre!(
            r"\b(token|accessToken|refreshToken|secret|apiKey|api_key|password|credential|privateKey|bearerToken)\b"
        );
        let log = [
            jre!(r"console\.(log|error|warn|info)\s*\("),
            jre!(r"logger\.\w+\s*\("),
            jre!(r"migrationsLogger\.\w+\s*\("),
            jre!(r"log\.\w+\s*\("),
            jre!(
                r"\{\s*(token|secret|apiKey|password|credential|accessToken|refreshToken)\s*[,}:]"
            ),
            jre!(r"JSON\.stringify\s*\(.*\b(token|secret|key|password)\b"),
        ];
        let error_return = [
            jre!(r"throw\s+new\s+\w*Error\s*\("),
            jre!(r"res\.(json|send|status)\s*\("),
            jre!(r"return.*\{.*error"),
            jre!(r"return.*message.*:"),
        ];
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if !secret_names.is_match(line) {
                continue;
            }
            let is_log = log.iter().any(|p| p.is_match(line));
            let is_err = error_return.iter().any(|p| p.is_match(line));
            if is_log || is_err {
                let label = if is_log {
                    "Secret variable in log statement"
                } else {
                    "Secret variable in error response"
                };
                out.push(hit_win("secret-in-log", &lines, i, 1, 2, label));
            }
        }
        out
    }
}
