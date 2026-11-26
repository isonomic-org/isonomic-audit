// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/dotnet-minimal-api.ts`.
// generated

use crate::prelude::*;

pub struct DotnetMinimalApi;

impl Matcher for DotnetMinimalApi {
    fn slug(&self) -> &str {
        "dotnet-minimal-api"
    }

    fn description(&self) -> &str {
        "ASP.NET Core minimal-API endpoint mappings (gated on .NET)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.cs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["dotnet"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "app.MapGet(\"/users\", () => users);",
            "app.MapPost(\"/login\", (LoginDto body) => Login(body));",
            "app.MapPut(\"/items/{id}\", UpdateItem);",
            "app.MapPatch(\"/items/{id}\", PatchItem);",
            "app.MapDelete(\"/items/{id}\", DeleteItem);",
            "app.MapMethods(\"/api\", new[] { \"GET\", \"POST\" }, Handler);",
            "app.MapGet(\"/admin\", AdminHandler).RequireAuthorization();",
            "app.MapGet(\"/public\", PublicHandler).AllowAnonymous();",
            "var builder = WebApplication.CreateBuilder(args);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(Tests|UnitTests|IntegrationTests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "dotnet-minimal-api",
            &[
                (
                    jre!(r"\bapp\.Map(?:Get|Post|Put|Patch|Delete|Methods)\s*\("),
                    "app.Map<Verb> registration",
                ),
                (jre!(r"\.RequireAuthorization\s*\("), ".RequireAuthorization() — auth gate"),
                (jre!(r"\.AllowAnonymous\s*\(\s*\)"), ".AllowAnonymous() — public route"),
                (
                    jre!(r"\bWebApplication\.CreateBuilder\s*\("),
                    "WebApplication.CreateBuilder() init",
                ),
            ],
            content,
        )
    }
}
