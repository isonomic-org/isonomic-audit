// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rate-limit-bypass.ts`.

use crate::prelude::*;

pub struct RateLimitBypass;

impl Matcher for RateLimitBypass {
    fn slug(&self) -> &str {
        "rate-limit-bypass"
    }

    fn description(&self) -> &str {
        "Sensitive endpoints that may lack rate limiting"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/app/api/**/route.{ts,tsx}",
            "**/apps/**/route.{ts,tsx}",
            "**/apps/**/route.*.ts",
            "**/services/**/endpoints/**/*.ts",
            "**/services/**/src/index.ts",
            "**/pages/api/**/*.{ts,tsx}",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "// login handler\nexport const POST = async (req) => signIn(req);",
            "// password reset\nexport async function POST(req) { return resetPassword(req); }",
            "// billing charge\nexport default async function (req, res) { charge(req); }",
            "// delete account\nexport const DELETE = (req) => removeUser(req);",
            "// data export\nexport default async function handler(req, res) { exportData(); }",
            "// generate token\nexport const POST = async (req) => createToken(req);",
            "// invite member\nexport default function handler(req, res) { invite(req); }",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let sensitive = [
            jre!(r"login|signin|sign.in|authenticate", "i"),
            jre!(r"password|passwd|reset.*password", "i"),
            jre!(r"billing|charge|payment|refund|invoice", "i"),
            jre!(r"delete.*account|remove.*user|deactivate", "i"),
            jre!(r"export|download.*data|bulk", "i"),
            jre!(r"api.key|token.*create|generate.*token", "i"),
            jre!(r"invite|add.*member|transfer.*ownership", "i"),
        ];
        if !sensitive.iter().any(|p| p.is_match(content) || p.is_match(file_path)) {
            return Vec::new();
        }
        if jre!(r"rateLimit|rate.limit|checkRateLimit|rateLimiter|throttle", "i").is_match(content)
        {
            return Vec::new();
        }
        let handlers = [
            jre!(r"export\s+(const\s+)?(GET|POST|PUT|DELETE|PATCH)\s*="),
            jre!(r"export\s+(async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)"),
            jre!(r"export\s+default"),
            jre!(r"withSchema\s*\("),
            jre!(r"withAuthentication\s*\("),
        ];
        let lines = lines(content);
        for (i, line) in lines.iter().enumerate() {
            if handlers.iter().any(|p| p.is_match(line)) {
                return vec![hit_win(
                    "rate-limit-bypass",
                    &lines,
                    i,
                    1,
                    4,
                    "Sensitive endpoint without rate limiting",
                )];
            }
        }
        Vec::new()
    }
}
