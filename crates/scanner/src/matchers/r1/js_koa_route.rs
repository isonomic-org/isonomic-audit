// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-koa-route.ts`.
// generated

use crate::prelude::*;

pub struct JsKoaRoute;

impl Matcher for JsKoaRoute {
    fn slug(&self) -> &str {
        "js-koa-route"
    }

    fn description(&self) -> &str {
        "Koa route registrations and middleware (gated on Koa)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs,cjs}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["koa"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "const app = new Koa();",
            "router.get(\"/users\", handler)",
            "router.post('/login', handler);",
            "router.put(\"/x\", h)",
            "router.del('/y', h)",
            "app.use(authMiddleware)",
            "import KoaRouter from \"@koa/router\";",
            "const r = KoaRouter();",
            "app.use(async (ctx, next) => { await next(); })",
            "async (ctx) => ctx.body = {}",
            "ctx.request.body",
            "ctx.query.page",
            "ctx.params.id",
            "ctx.state.user",
            "ctx.throw(401)",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        if jre!(r"node_modules").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "js-koa-route",
            &[
                (
                    jre!(r"\b(?:router|app)\.(?:get|post|put|patch|del|delete|all|use)\s*\("),
                    "Koa router method registration",
                ),
                (jre!(r"new\s+Koa\s*\("), "new Koa() instantiation"),
                (jre!(r"\bKoaRouter\s*\(|@koa\/router"), "@koa/router import or factory"),
                (jre!(r"async\s*\(\s*ctx\s*[,)]"), "Koa middleware (ctx) signature"),
                (jre!(r"\bctx\.(?:request|query|params|state|throw)\b"), "ctx.* accessor"),
            ],
            content,
        )
    }
}
