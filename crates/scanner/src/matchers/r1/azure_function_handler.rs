// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/azure-function-handler.ts`.
// generated

use crate::prelude::*;

pub struct AzureFunctionHandler;

impl Matcher for AzureFunctionHandler {
    fn slug(&self) -> &str {
        "azure-function-handler"
    }

    fn description(&self) -> &str {
        "Azure Functions Node/Python/JS handler signatures (gated on Azure Functions)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs,cjs,py}", "**/function.json"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate = MatcherGate {
            tech: &["azure-functions"],
            sentinel_files: &[],
            sentinel_contains: None,
        };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "module.exports = async function (context, req) { context.res = { body: \"ok\" } }",
            "module.exports = async function(context, req) {\n  context.log(\"hi\");\n}",
            "def main(req: func.HttpRequest) -> func.HttpResponse:\n    return func.HttpResponse(\"hi\")",
            "{ \"authLevel\": \"anonymous\", \"type\": \"httpTrigger\" }",
            "{ \"authLevel\": \"function\" }",
            "{ \"authLevel\": \"admin\" }",
            "app.http('httpTrigger1', { methods: ['GET'], handler: async (req, ctx) => {} })",
            "app.http(\"api\", { handler: myHandler })",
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
            "azure-function-handler",
            &[
                (
                    jre!(r"module\.exports\s*=\s*async\s*function\s*\(\s*context\b"),
                    "module.exports = async function(context, req) — Azure Functions Node",
                ),
                (
                    jre!(r"^\s*def\s+main\s*\(\s*req\s*:\s*func\.HttpRequest", "m"),
                    "Python def main(req: func.HttpRequest)",
                ),
                (
                    jre!(r#""authLevel"\s*:\s*"(?:anonymous|function|admin)""#),
                    "function.json authLevel — confirm anonymous is intentional",
                ),
                (
                    jre!(r#"\bapp\.http\s*\(\s*['"][^'"]+['"]\s*,"#),
                    "app.http('name', { handler }) — Functions v4 model",
                ),
            ],
            content,
        )
    }
}
