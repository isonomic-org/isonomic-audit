// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/lambda-aws-handler.ts`.
// generated

use crate::prelude::*;

pub struct LambdaAwsHandler;

impl Matcher for LambdaAwsHandler {
    fn slug(&self) -> &str {
        "lambda-aws-handler"
    }

    fn description(&self) -> &str {
        "AWS Lambda handler signatures across Node/Python/Java (gated on aws-lambda)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs,cjs,py,java,kt}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["aws-lambda"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "exports.handler = async (event, context) => { return { statusCode: 200 } }",
            "exports.handler = (event, context, callback) => callback(null, {})",
            "def lambda_handler(event, context):\n    return {\"statusCode\": 200}",
            "public class Handler implements RequestHandler<APIGatewayProxyEvent, APIGatewayProxyResponseEvent> {}",
            "class MyHandler implements RequestHandler<S3Event, String> { }",
            "import { APIGatewayProxyEvent, APIGatewayProxyResult } from \"aws-lambda\";",
            "const evt: APIGatewayV2Event = event;",
            "const claims = event.requestContext.authorizer.claims;",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        if jre!(r"node_modules").is_match(file_path) {
            return Vec::new();
        }
        if jre!(r"\b(?:tests?|test)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "lambda-aws-handler",
            &[
                (
                    jre!(r"exports\.handler\s*=\s*(?:async\s*)?\(\s*event\b"),
                    "Node.js exports.handler = (event, context) => ...",
                ),
                (
                    jre!(r"^\s*def\s+lambda_handler\s*\(\s*event\s*,\s*context\s*\)", "m"),
                    "Python def lambda_handler(event, context)",
                ),
                (jre!(r"\bimplements\s+RequestHandler<[^>]+>"), "Java RequestHandler<I,O> impl"),
                (
                    jre!(r"\bAPIGateway(?:Proxy|V2)Event\b|\bAPIGatewayProxyResult\b"),
                    "API Gateway event types",
                ),
                (jre!(r"\bevent\.requestContext\.authorizer\b"), "API Gateway authorizer claim"),
            ],
            content,
        )
    }
}
