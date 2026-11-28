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
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let is_cron_route = jre!(r"cron", "i").is_match(file_path);
        let has_secret = jre!(r"CRON_SECRET").is_match(content);
        if !is_cron_route && !has_secret {
            return Vec::new();
        }
        let has_handler =
            jre!(r"export\s+(async\s+)?function\s+(GET|POST)|export\s+(const\s+)?(GET|POST)")
                .is_match(content);
        let lines = lines(content);
        let mut out = Vec::new();
        if is_cron_route && has_handler {
            if !has_secret {
                for (i, line) in lines.iter().enumerate() {
                    if jre!(r"export\s+(async\s+)?function|export\s+(const\s+)?(GET|POST)")
                        .is_match(line)
                    {
                        out.push(hit_win(
                            "cron-secret-check",
                            &lines,
                            i,
                            1,
                            3,
                            "Cron route handler without CRON_SECRET validation",
                        ));
                        break;
                    }
                }
            } else {
                for (i, line) in lines.iter().enumerate() {
                    if jre!(r"CRON_SECRET").is_match(line) {
                        out.push(hit(
                            "cron-secret-check",
                            &lines,
                            i,
                            "CRON_SECRET check (verify not bypassable when env var unset)",
                        ));
                    }
                }
            }
        }
        out
    }
}
