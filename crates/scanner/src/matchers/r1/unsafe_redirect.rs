// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/unsafe-redirect.ts`.

use crate::prelude::*;

pub struct UnsafeRedirect;

impl Matcher for UnsafeRedirect {
    fn slug(&self) -> &str {
        "unsafe-redirect"
    }

    fn description(&self) -> &str {
        "Redirects that may bypass validNextRedirect() — open redirect risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "redirect(req.body.next);",
            "redirect(query.target);",
            "redirect(searchParams.get(\"u\"));",
            "redirect(params.next);",
            "redirect(`/${req.body.path}`);",
            "NextResponse.redirect(new URL(target, base));",
            "// x-app-redirect-uri header\nredirect(target);",
            "// returnUrl from query\nredirect(target);",
            "// returnTo param\nredirect(t);",
            "// redirectUrl from body\nredirect(t);",
            "// redirect.uri from header\nredirect(t);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
