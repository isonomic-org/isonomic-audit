// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/security-behind-flag.ts`.

use crate::prelude::*;

pub struct SecurityBehindFlag;

impl Matcher for SecurityBehindFlag {
    fn slug(&self) -> &str {
        "security-behind-flag"
    }

    fn description(&self) -> &str {
        "Security-critical code gated by feature flags — fails open when flag is off"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx,lua,go}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "if (featureFlag(\"strict-auth\")) {\n  await verifyToken(req);\n}",
            "if (feature_flag.is_enabled(\"waf\")) {\n  await firewallCheck(req);\n}",
            "if (LaunchDarkly.variation(\"rate-limit\", false)) {\n  throttle(req);\n}",
            "const variant = client.variation(\"csrf-check\");\nif (variant) {\n  validateCsrf(req);\n}",
            "if (statsig.checkGate(\"strip-headers\")) {\n  sanitize(req.headers);\n}",
            "if (flag_enabled(\"encryption\")) {\n  encrypt(payload);\n}",
            "if (isEnabled(\"auth-required\")) {\n  await verifyToken(req);\n}",
            "if (isFeatureEnabled(\"rate-limit\")) {\n  throttle(req);\n}",
            "const flag = experiment(\"hmac-check\");\nif (flag) {\n  hmac(secret, body);\n}",
            "if (getFlag(\"strict-cors\")) {\n  applyCors(req);\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
