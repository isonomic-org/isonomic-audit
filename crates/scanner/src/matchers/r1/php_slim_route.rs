// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/php-slim-route.ts`.
// generated

use crate::prelude::*;

pub struct PhpSlimRoute;

impl Matcher for PhpSlimRoute {
    fn slug(&self) -> &str {
        "php-slim-route"
    }

    fn description(&self) -> &str {
        "Slim Framework route registrations (gated on Slim)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.php"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["slim"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "$app->get('/users', function ($request, $response) { return $response; });",
            "$app->post(\"/login\", LoginAction::class);",
            "$app->put('/items/{id}', $handler);",
            "$app->patch('/items/{id}', $handler);",
            "$app->delete('/items/{id}', $handler);",
            "$app->any('/health', $healthHandler);",
            "$app->map(['GET', 'POST'], '/x', $h);",
            "$app->group('/api', function ($group) { /* ... */ })->add(new AuthMiddleware());",
            "$app->add(new SessionMiddleware($settings));",
            "$body = $request->getParsedBody();",
            "$id = $request->getAttribute('id');",
            "$q = $request->getQueryParams();",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|vendor)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "php-slim-route",
            &[
                (
                    jre!(r"\$app->(?:get|post|put|patch|delete|map|any)\s*\("),
                    "$app->method route registration",
                ),
                (jre!(r"\$app->group\s*\("), "$app->group(...) middleware scope"),
                (jre!(r"->add\s*\(\s*new\s+\w+Middleware"), "->add(new ...Middleware) attach"),
                (
                    jre!(r"\$request->(?:getQueryParams|getParsedBody|getAttribute)\s*\("),
                    "PSR-7 request accessor",
                ),
            ],
            content,
        )
    }
}
