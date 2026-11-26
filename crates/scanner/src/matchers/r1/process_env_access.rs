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
        if jre!(r"\.(test|spec|mock|stub)\.", "i").is_match(file_path)
            || jre!(r"node_modules|\.next|dist\/|\.d\.ts$").is_match(file_path)
        {
            return Vec::new();
        }
        let re = jre!(r#"process\.env\.(\w+)|process\.env\[['"](\w+)['"]\]"#);
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let Some(c) = re.captures(line) else { continue };
            let var = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
            out.push(hit_win("process-env-access", &lines, i, 1, 2, &format!("process.env.{var}")));
        }
        out
    }

}
