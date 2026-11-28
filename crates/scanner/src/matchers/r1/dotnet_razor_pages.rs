// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/dotnet-razor-pages.ts`.
// generated

use crate::prelude::*;

pub struct DotnetRazorPages;

impl Matcher for DotnetRazorPages {
    fn slug(&self) -> &str {
        "dotnet-razor-pages"
    }

    fn description(&self) -> &str {
        "Razor Pages OnGet/OnPost handlers (gated on .NET)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/Pages/**/*.cshtml.cs", "**/*.cshtml.cs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["dotnet"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "public class IndexModel : PageModel",
            "public class LoginModel : PageModel {",
            "public Task OnGet() {",
            "public Task<IActionResult> OnPost() {",
            "public async Task OnGetAsync() {",
            "public async Task<IActionResult> OnPostAsync() {",
            "public async Task OnPutAsync() {",
            "public Task<IActionResult> OnDeleteAsync() {",
            "[BindProperty]",
            "[BindProperty(SupportsGet = true)]",
            "[ValidateAntiForgeryToken]",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(Tests|UnitTests|IntegrationTests)\/").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "dotnet-razor-pages",
            &[
                (jre!(r"\bclass\s+\w+\s*:\s*PageModel\b"), "PageModel subclass"),
                (
                    jre!(
                        r"\bpublic\s+(?:async\s+)?(?:Task<?[^>]*>?\s+)?On(?:Get|Post|Put|Delete)(?:Async)?\s*\("
                    ),
                    "OnGet/OnPost handler",
                ),
                (jre!(r"\[\s*BindProperty\b"), "[BindProperty] (request-bound input)"),
                (
                    jre!(r"\[\s*ValidateAntiForgeryToken\s*\]"),
                    "[ValidateAntiForgeryToken] CSRF guard",
                ),
            ],
            content,
        )
    }
}
