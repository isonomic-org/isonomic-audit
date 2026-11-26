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
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
