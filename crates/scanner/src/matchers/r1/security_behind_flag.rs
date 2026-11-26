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
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let flags = [
            jre!(
                r"feature_?flag|featureFlag|LaunchDarkly|variation\s*\(|statsig|flag_enabled",
                "i"
            ),
            jre!(r"isEnabled\s*\(|isFeatureEnabled"),
            jre!(r"experiment\s*\(|getFlag\s*\("),
        ];
        let security = [
            jre!(r"sanitize|strip.*header|clear_header|remove.*header", "i"),
            jre!(r"auth|verify|validate.*token|check.*permission", "i"),
            jre!(r"waf|firewall|block|deny|reject", "i"),
            jre!(r"rate.?limit|throttle", "i"),
            jre!(r"csrf|cors|xss|injection", "i"),
            jre!(r"encrypt|decrypt|sign|hmac", "i"),
        ];
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if !flags.iter().any(|p| p.is_match(line)) {
                continue;
            }
            let context = around(&lines, i, 3, 4);
            if security.iter().any(|p| p.is_match(&context)) {
                out.push(hit(
                    "security-behind-flag",
                    &lines,
                    i,
                    "Security operation gated by feature flag — verify fail-safe when flag is off",
                ));
            }
        }
        out
    }
}
