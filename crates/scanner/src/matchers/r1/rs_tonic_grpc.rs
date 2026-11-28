// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rs-tonic-grpc.ts`.
// generated

use crate::prelude::*;

pub struct RsTonicGrpc;

impl Matcher for RsTonicGrpc {
    fn slug(&self) -> &str {
        "rs-tonic-grpc"
    }

    fn description(&self) -> &str {
        "Tonic gRPC service implementations (gated on Tonic)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["tonic"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "#[tonic::async_trait]",
            "#[ tonic::async_trait ]",
            "impl Greeter for MyGreeter {",
            "impl UserService for UserServiceImpl {",
            "async fn say_hello(&self, request: Request<HelloRequest>) -> Result<Response<HelloReply>, Status> {",
            "let response: Response<UserReply> = ...;",
            "return Err(Status::unauthenticated(\"missing token\"));",
            "Status::permission_denied(\"forbidden\")",
            "Status::invalid_argument(\"bad input\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|examples)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-tonic-grpc",
            &[
                (jre!(r"#\[\s*tonic::async_trait\s*\]"), "#[tonic::async_trait] impl"),
                (jre!(r"\bimpl\s+\w+\s+for\s+\w+\s*\{"), "service trait implementation"),
                (jre!(r"\bRequest<[^>]+>|\bResponse<[^>]+>"), "Request/Response shape"),
                (
                    jre!(r"\bStatus::(?:unauthenticated|permission_denied|invalid_argument)"),
                    "Status response",
                ),
            ],
            content,
        )
    }
}
