// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/trpc-public-procedure.ts`.

use crate::prelude::*;

pub struct TrpcPublicProcedure;

impl Matcher for TrpcPublicProcedure {
    fn slug(&self) -> &str {
        "trpc-public-procedure"
    }

    fn description(&self) -> &str {
        "tRPC publicProcedure used in a router that looks authenticated — verify it should not be authedProcedure"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["trpc"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "export const listUsers = publicProcedure.query(({ ctx }) => {\n  return ctx.prisma.user.findMany({ where: { id: ctx.session.user.id } });\n});",
            "publicProcedure.input(z.object({})).mutation(({ ctx }) => {\n  return ctx.user.id;\n});",
            "publicProcedure.input(schema).query(async ({ ctx, input }) => {\n  const userId = ctx.userId;\n  return userId;\n});",
            "publicProcedure.use(async ({ ctx, next }) => {\n  if (!ctx.session) throw new Error();\n  return next();\n});",
            "export const getMe = publicProcedure.query(({ ctx }) => {\n  return ctx.currentUser;\n});",
            "publicProcedure.mutation(async ({ ctx }) => {\n  return getSession(ctx);\n});",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.(ts|tsx)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
        {
            return Vec::new();
        }
        if !jre!(r"\bpublicProcedure\b").is_match(content)
            || jre!(r"\/procedures\/publicProcedure\.|\/publicViewer\/").is_match(file_path)
        {
            return Vec::new();
        }
        let session =
            jre!(r"\bctx\.(?:session|user|userId|currentUser|prisma)|getSession\s*\(\s*ctx");
        let authed_path = jre!(
            r"\/(?:viewer|admin|organizations?|teams?|settings|billing|payments?|workflows?)\/"
        )
        .is_match(file_path);
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if !jre!(r"\bpublicProcedure\s*\.\s*(?:input|query|mutation|use)\b").is_match(line) {
                continue;
            }
            let reaches = session.is_match(&around(&lines, i, 2, 12));
            if !authed_path && !reaches {
                continue;
            }
            let label = if reaches {
                "publicProcedure used in router that looks authenticated (handler reads ctx.session/user) — verify intent"
            } else {
                "publicProcedure used in router that looks authenticated — verify intent"
            };
            out.push(hit_win("trpc-public-procedure", &lines, i, 2, 4, label));
        }
        out
    }
}
