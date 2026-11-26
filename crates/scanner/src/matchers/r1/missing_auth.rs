// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/missing-auth.ts`.

use crate::prelude::*;

pub struct MissingAuth;

impl Matcher for MissingAuth {
    fn slug(&self) -> &str {
        "missing-auth"
    }

    fn description(&self) -> &str {
        "All HTTP request entry points — flagged as weak candidates for auth review"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/api/**/*.{ts,tsx,js,jsx}",
            "**/app/api/**/*.{ts,tsx,js,jsx}",
            "**/pages/api/**/*.{ts,tsx,js,jsx}",
            "**/routes/**/*.{ts,tsx,js,jsx}",
            "**/server/**/*.{ts,tsx,js,jsx}",
            "**/*.{ts,tsx,js,jsx}",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "export async function GET(req) { return Response.json({}); }",
            "export function POST(req) { return new Response(\"\"); }",
            "export const GET = async () => Response.json({});",
            "export let PUT = (req) => new Response(\"\");",
            "export default async function handler(req, res) { res.json({}); }",
            "export default function (req, res) { res.end(); }",
            "router.get(\"/items\", (req, res) => res.json([]));",
            "app.post(\"/login\", handler);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let has_backend_auth = [
            jre!(r"withSchema\s*\("),
            jre!(r"withAuthentication\s*\("),
            jre!(r"authMiddleware"),
            jre!(r"withAuth\s*\("),
            jre!(r"requireAuth"),
            jre!(r"authTeamOrUserReq"),
            jre!(r"performOIDCOrTeamOrUserAuth"),
        ]
        .iter()
        .any(|p| p.is_match(content));
        if has_backend_auth {
            return Vec::new();
        }
        let lines = lines(content);
        let handlers = [
            (
                jre!(r"export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"),
                "Next.js App Router handler",
            ),
            (
                jre!(r"export\s+(const|let)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*="),
                "Next.js App Router handler (arrow)",
            ),
            (jre!(r"export\s+default\s+(async\s+)?function"), "default export handler"),
            (jre!(r"router\.(get|post|put|patch|delete|all)\s*\("), "router method handler"),
            (jre!(r"app\.(get|post|put|patch|delete|all)\s*\("), "app method handler"),
            (jre!(r#"\.route\s*\(\s*['"]\/"#), "route definition"),
        ];
        let mut out = Vec::new();
        for (re, label) in handlers {
            for (i, line) in lines.iter().enumerate() {
                if re.is_match(line) {
                    out.push(hit(
                        "missing-auth",
                        &lines,
                        i,
                        &format!("HTTP entry point: {label} (weak candidate)"),
                    ));
                }
            }
        }
        out
    }

}
