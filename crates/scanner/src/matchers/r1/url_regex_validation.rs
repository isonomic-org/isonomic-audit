// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/url-regex-validation.ts`.

use crate::prelude::*;

pub struct UrlRegexValidation;

impl Matcher for UrlRegexValidation {
    fn slug(&self) -> &str {
        "url-regex-validation"
    }

    fn description(&self) -> &str {
        "Regex-based URL/hostname validation with .+ or .* patterns — bypassable"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const re = new RegExp(\"https?://.+\\\\.example\\\\.com\");\nif (re.test(url)) ok();",
            "if (/^https?:\\/\\/.+\\.trusted\\.com/.test(url)) ok();",
            "const ok = /https?:.+\\.example\\.com/.test(url);",
            "const re = /https?:.*\\.foo\\.com/;\nif (re.test(url)) good();",
            "const u = new URL(req.query.target);",
            "const u = new URL(params.url);",
            "const u = new URL(body.callbackUrl);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let has_url_regex = (jre!(r"https?.*\.\+|https?.*\.\*").is_match(line)
                && jre!(r"RegExp|\/.*\/|\.test|\.match").is_match(line))
                || jre!(r"new RegExp\s*\(.*https?").is_match(line)
                || jre!(r"\/\^?https?:.*\.\+.*\/").is_match(line);
            let unchecked = jre!(r"new\s+URL\s*\(").is_match(line)
                && !jre!(r"\.hostname\s*===|\.host\s*===")
                    .is_match(&lines[i..(i + 5).min(lines.len())].join("\n"));
            if has_url_regex {
                out.push(hit_win(
                    "url-regex-validation",
                    &lines,
                    i,
                    1,
                    3,
                    "URL validation regex with greedy wildcard (.+ or .*) — may be bypassable",
                ));
            } else if unchecked && jre!(r"req\.|params\.|query\.|body\.|parsed\.").is_match(line) {
                out.push(hit_win(
                    "url-regex-validation",
                    &lines,
                    i,
                    1,
                    3,
                    "new URL() from request input without hostname validation",
                ));
            }
        }
        out
    }
}
