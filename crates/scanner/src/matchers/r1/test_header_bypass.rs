// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/test-header-bypass.ts`.

use crate::prelude::*;

pub struct TestHeaderBypass;

impl Matcher for TestHeaderBypass {
    fn slug(&self) -> &str {
        "test-header-bypass"
    }

    fn description(&self) -> &str {
        "Test/debug headers that bypass security checks in production"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "if (req.headers[\"x-automated-test\"]) skip();",
            "if (req.headers[\"x-test-bypass\"]) return next();",
            "if (headers.get(\"x-debug\")) bypass();",
            "if (req.headers[\"x-internal\"]) skipAuth();",
            "if (req.headers[\"x-bypass\"]) disable();",
            "if (req.headers[\"x-skip-auth\"]) return next();",
            "if (req.headers[\"x-no-rate-limit\"]) skip();",
            "if (req.headers[\"x-admin\"]) bypass();",
            "if (\"test\" === headers[\"x-mode\"]) return true;",
            "if (headers[\"x-something\"] === \"test\") skip();",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec|mock|stub)\.", "i").is_match(file_path)
            || jre!(r"node_modules|\.next|dist\/").is_match(file_path)
        {
            return Vec::new();
        }
        let patterns = [
            (jre!(r"x-automated-test", "i"), "x-automated-test header"),
            (jre!(r"x-test-", "i"), "x-test-* header"),
            (jre!(r"x-debug", "i"), "x-debug header"),
            (jre!(r"x-internal", "i"), "x-internal header"),
            (jre!(r"x-bypass", "i"), "x-bypass header"),
            (jre!(r"x-skip-auth", "i"), "x-skip-auth header"),
            (jre!(r"x-no-rate-limit", "i"), "x-no-rate-limit header"),
            (jre!(r"x-admin", "i"), "x-admin header"),
            (jre!(r#"['"]test['"].{0,40}===.{0,40}headers"#, "i"), "test value in header check"),
            (jre!(r#"headers.{0,80}['"]test['"]"#, "i"), "header compared to test"),
        ];
        let skips = jre!(r"if\s*\(|skip|bypass|disable|return\s+(true|next)|continue");
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let ctx = around(&lines, i, 3, 3);
            if let Some((_, label)) =
                patterns.iter().find(|(re, _)| re.is_match(line) && skips.is_match(&ctx))
            {
                let label = format!("{label} — may bypass security in production");
                out.push(hit("test-header-bypass", &lines, i, &label));
            }
        }
        out
    }
}
