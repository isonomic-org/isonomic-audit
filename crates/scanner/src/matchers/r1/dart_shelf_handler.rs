// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/dart-shelf-handler.ts`.
// generated

use crate::prelude::*;

pub struct DartShelfHandler;

impl Matcher for DartShelfHandler {
    fn slug(&self) -> &str {
        "dart-shelf-handler"
    }

    fn description(&self) -> &str {
        "Dart Shelf handlers and Router routes (gated on dart)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.dart"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["dart"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "final router = Router();",
            "var app = Router()..get('/', (req) => Response.ok('hi'));",
            "router.get('/users', listUsers);",
            "router.post('/users', (Request req) async => Response.ok(''));",
            "router.put('/users/<id>', updateUser);",
            "router.patch('/users/<id>', patchUser);",
            "router.delete('/users/<id>', deleteUser);",
            "router.head('/health', healthCheck);",
            "router.options('/cors', corsHandler);",
            "router.all('/<ignored|.*>', notFound);",
            "Response handler(Request request) { return Response.ok(''); }",
            "Future<Response> _users(Request req) async { return Response.ok(''); }",
            "final pipeline = Pipeline().addMiddleware(logRequests()).addHandler(router);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(test|tests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "dart-shelf-handler",
            &[
                (jre!(r"\bRouter\s*\(\s*\)"), "shelf_router Router() factory"),
                (
                    jre!(r"\.(?:get|post|put|patch|delete|head|options|all)\s*\(\s*'[^']+'\s*,"),
                    "router.<verb>('/path', handler)",
                ),
                (jre!(r"\bRequest\s+\w+\s*\)"), "Handler signature taking shelf Request"),
                (jre!(r"\bPipeline\s*\(\s*\)\.addMiddleware\b"), "Pipeline().addMiddleware"),
            ],
            content,
        )
    }
}
