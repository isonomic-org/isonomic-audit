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
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let has_redirect = jre!(
            r"redirect\s*\(|NextResponse\.redirect|router\.push|router\.replace|window\.location",
            "i"
        )
        .is_match(content);
        if !has_redirect {
            return Vec::new();
        }
        let has_validation = jre!(r"validNextRedirect").is_match(content);
        let lines = lines(content);
        let patterns = [
            (
                jre!(r"redirect\s*\(\s*(req\.|request\.|params\.|query\.|searchParams|body\.)"),
                "redirect() with request-derived URL",
            ),
            (jre!(r"redirect\s*\(\s*`[^`]*\$\{"), "redirect() with interpolated URL"),
            (
                jre!(r"NextResponse\.redirect\s*\(\s*new\s+URL\s*\("),
                "NextResponse.redirect with dynamic URL",
            ),
            (
                jre!(r"x-app-redirect-uri|redirect.uri|redirectUrl|returnUrl|returnTo", "i"),
                "Redirect URL from header/param",
            ),
        ];
        let mut out = Vec::new();
        for (re, label) in patterns {
            for (i, line) in lines.iter().enumerate() {
                if re.is_match(line) {
                    let pattern = if has_validation {
                        format!("{label} (validNextRedirect in scope — verify usage)")
                    } else {
                        format!("{label} (NO validNextRedirect — investigate)")
                    };
                    out.push(hit("unsafe-redirect", &lines, i, &pattern));
                }
            }
        }
        out
    }
}
