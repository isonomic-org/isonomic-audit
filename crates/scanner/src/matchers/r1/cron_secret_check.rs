// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/cron-secret-check.ts`.

use crate::prelude::*;

pub struct CronSecretCheck;

impl Matcher for CronSecretCheck {
    fn slug(&self) -> &str {
        "cron-secret-check"
    }

    fn description(&self) -> &str {
        "Cron endpoints — verify CRON_SECRET validation is present and not bypassable when env unset"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/cron/**/*.{ts,tsx,js,jsx}",
            "**/crons/**/*.{ts,tsx,js,jsx}",
            "**/api/cron*/**/*.{ts,tsx,js,jsx}",
            "**/app/api/**/route.{ts,tsx}",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "// CRON_SECRET check on cron route\nexport async function GET(req: Request) {\n  if (req.headers.get(\"authorization\") !== `Bearer ${process.env.CRON_SECRET}`) {\n    return new Response(\"unauthorized\", { status: 401 });\n  }\n  return new Response(\"ok\");\n}",
            "// CRON_SECRET handler\nexport const POST = async (req) => {\n  const secret = process.env.CRON_SECRET;\n  if (req.headers.get(\"x-cron-secret\") !== secret) {\n    return new Response(\"nope\", { status: 401 });\n  }\n  return Response.json({ ok: true });\n};",
            "// cron auth via CRON_SECRET\nexport async function GET(req) {\n  const auth = req.headers.get(\"authorization\");\n  if (auth !== `Bearer ${process.env.CRON_SECRET}`) return new Response(null, { status: 401 });\n  await runCron();\n  return new Response(\"done\");\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
