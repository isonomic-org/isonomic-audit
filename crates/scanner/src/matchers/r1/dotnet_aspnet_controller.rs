// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/dotnet-aspnet-controller.ts`.
// generated

use crate::prelude::*;

pub struct DotnetAspnetController;

impl Matcher for DotnetAspnetController {
    fn slug(&self) -> &str {
        "dotnet-aspnet-controller"
    }

    fn description(&self) -> &str {
        "ASP.NET Core controllers and authorization attributes (gated on .NET)"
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
            "public class UsersController : ControllerBase",
            "public class HomeController : Controller",
            "[ApiController]",
            "[ ApiController ]",
            "[Route(\"api/[controller]\")]",
            "[HttpGet(\"{id}\")]",
            "[HttpPost]",
            "[HttpPut(\"{id}\")]",
            "[HttpPatch(\"{id}\")]",
            "[HttpDelete(\"{id}\")]",
            "[HttpHead]",
            "[HttpOptions]",
            "[AllowAnonymous]",
            "[Authorize]",
            "[Authorize(Roles = \"Admin\")]",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(Tests|UnitTests|IntegrationTests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "dotnet-aspnet-controller",
            &[
                (
                    jre!(r"\bclass\s+\w+\s*:\s*(?:Controller|ControllerBase)\b"),
                    "ControllerBase / Controller subclass",
                ),
                (jre!(r"\[\s*ApiController\s*\]"), "[ApiController] attribute"),
                (jre!(r"\[\s*Route\s*\("), "[Route] attribute"),
                (
                    jre!(r"\[\s*Http(?:Get|Post|Put|Patch|Delete|Head|Options)\s*\(?"),
                    "[HttpMethod] attribute",
                ),
                (jre!(r"\[\s*AllowAnonymous\s*\]"), "[AllowAnonymous] — opens public access"),
                (jre!(r"\[\s*Authorize(?:\s*\([^)]*\))?\s*\]"), "[Authorize] auth gate"),
            ],
            content,
        )
    }
}
