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
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
