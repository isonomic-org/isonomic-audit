// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rs-lambda-runtime.ts`.
// generated

use crate::prelude::*;

pub struct RsLambdaRuntime;

impl Matcher for RsLambdaRuntime {
    fn slug(&self) -> &str {
        "rs-lambda-runtime"
    }

    fn description(&self) -> &str {
        "Rust AWS Lambda handlers via lambda_runtime (gated on lambda-rs)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["lambda-rs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "lambda_runtime::run(service_fn(handler)).await?;",
            "lambda_runtime::run( service_fn ( my_handler ) ).await?;",
            "async fn handler(event: LambdaEvent<Request>) -> Result<Response, Error> {}",
            "let event: LambdaEvent<ApiGatewayProxyRequest> = e;",
            "use aws_lambda_events::event::apigw::ApiGatewayProxyRequest;",
            "aws_lambda_events::sqs::SqsEvent",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(tests|examples)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-lambda-runtime",
            &[
                (
                    jre!(r"\blambda_runtime::run\s*\(\s*service_fn\s*\("),
                    "lambda_runtime::run(service_fn(handler))",
                ),
                (jre!(r"\bLambdaEvent<[^>]+>"), "LambdaEvent shape"),
                (jre!(r"\baws_lambda_events::"), "AWS event types (APIGatewayProxyRequest, etc.)"),
            ],
            content,
        )
    }
}
