// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-catchall-router.ts`.

use crate::prelude::*;

pub struct JsNextjsCatchallRouter;

impl Matcher for JsNextjsCatchallRouter {
    fn slug(&self) -> &str {
        "catchall-router"
    }

    fn description(&self) -> &str {
        "Catch-all route with internal router (Elysia/Hono/Express) — single auth entry point"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/[[...rest]]/route.{ts,tsx}",
            "**/[[...slug]]/route.{ts,tsx}",
            "**/[...rest]/route.{ts,tsx}",
            "**/[...slug]/route.{ts,tsx}",
            "**/[[...catchAll]]/route.{ts,tsx}",
        ]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "import { Elysia } from 'elysia';\nconst app = new Elysia();\nexport const GET = app.handle;",
            "import { Hono } from 'hono';\nconst app = new Hono();\nexport const GET = (req) => app.fetch(req);",
            "import express from 'express';\nconst app = express();\nexport const POST = (req) => app(req);",
            "import { Router } from 'itty-router';\nconst router = Router();\nexport const GET = (req) => router.handle(req);",
            "const router = createRouter();\nexport const GET = (req) => handleRequest(req);",
            "export async function GET(request) { return Response.json({}) }",
            "export const POST = async (req) => Response.json({})",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
