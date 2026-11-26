// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-graphql-resolver.ts`.
// generated

use crate::prelude::*;

pub struct JsGraphqlResolver;

impl Matcher for JsGraphqlResolver {
    fn slug(&self) -> &str {
        "js-graphql-resolver"
    }

    fn description(&self) -> &str {
        "GraphQL resolvers (Apollo / Yoga / Mercurius) — entry-point surface (gated on graphql)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs,cjs}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["graphql"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "const resolvers = { Query: { user: () => null } }",
            "const resolver = { Query: { me: () => null } }",
            "Mutation: { createUser: async (_p, args) => ({}) }",
            "Subscription: { onMessage: { subscribe: () => pubsub.asyncIterator(\"MSG\") } }",
            "@Query(() => User)\n  async user() {}",
            "@Mutation(() => Boolean)\n  async deleteUser() {}",
            "@Resolver(() => User)\nclass UserResolver {}",
            "const userId = context.userId;",
            "if (!context.user) throw new Error(\"unauth\")",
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
            "js-graphql-resolver",
            &[
                (jre!(r"\bresolvers?\s*[:=]\s*\{\s*Query\s*:"), "resolvers Query map"),
                (jre!(r"\bMutation\s*:\s*\{"), "Mutation resolver map"),
                (jre!(r"\bSubscription\s*:\s*\{"), "Subscription resolver"),
                (
                    jre!(r"@(?:Query|Mutation|Resolver)\s*\("),
                    "type-graphql / Nest GraphQL decorator",
                ),
                (jre!(r"\bcontext\.\w+"), "context.* (auth identity carrier — confirm wiring)"),
            ],
            content,
        )
    }
}
