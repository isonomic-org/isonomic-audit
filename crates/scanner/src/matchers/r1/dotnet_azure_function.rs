// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/dotnet-azure-function.ts`.
// generated

use crate::prelude::*;

pub struct DotnetAzureFunction;

impl Matcher for DotnetAzureFunction {
    fn slug(&self) -> &str {
        "dotnet-azure-function"
    }

    fn description(&self) -> &str {
        "Azure Functions C# entry points (gated on Azure Functions)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.cs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate = MatcherGate {
            tech: &["azure-functions", "dotnet"],
            sentinel_files: &[],
            sentinel_contains: None,
        };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "[FunctionName(\"HttpTriggerCSharp\")]",
            "[ FunctionName ( \"ProcessOrder\" ) ]",
            "[Function(\"MyIsolatedFunction\")]",
            "[Function ( \"QueueProcessor\" )]",
            "[HttpTrigger(AuthorizationLevel.Anonymous, \"get\", \"post\")]",
            "[HttpTrigger(AuthorizationLevel.Function, \"post\", Route = \"items\")]",
            "[HttpTrigger(AuthorizationLevel.Admin, \"delete\")]",
            "[ServiceBusTrigger(\"orders\", Connection = \"ServiceBus\")]",
            "[QueueTrigger(\"myqueue\", Connection = \"AzureWebJobsStorage\")]",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(Tests|UnitTests|IntegrationTests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "dotnet-azure-function",
            &[
                (
                    jre!(r#"\[\s*FunctionName\s*\(\s*"[^"]+"\s*\)\s*\]"#),
                    "[FunctionName(...)] attribute",
                ),
                (jre!(r#"\[\s*Function\s*\(\s*"[^"]+"\s*\)\s*\]"#), "[Function(...)] attribute"),
                (
                    jre!(
                        r"\[\s*HttpTrigger\s*\(\s*AuthorizationLevel\.(Anonymous|Function|Admin)\b"
                    ),
                    "[HttpTrigger(AuthorizationLevel.X)] — verify Anonymous is intentional",
                ),
                (jre!(r"\[\s*ServiceBusTrigger\b|\[\s*QueueTrigger\b"), "queue trigger entry"),
            ],
            content,
        )
    }
}
