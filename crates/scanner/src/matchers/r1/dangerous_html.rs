// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/dangerous-html.ts`.

use crate::prelude::*;

pub struct DangerousHtml;

impl Matcher for DangerousHtml {
    fn slug(&self) -> &str {
        "dangerous-html"
    }

    fn description(&self) -> &str {
        "dangerouslySetInnerHTML and innerHTML with source classification"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{tsx,jsx,ts,js}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "<div dangerouslySetInnerHTML={{ __html: html }} />",
            "<span dangerouslySetInnerHTML={{ __html: props.body }} />",
            "el.innerHTML = data;",
            "node.innerHTML = result;",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if !(jre!(r"dangerouslySetInnerHTML").is_match(line)
                || jre!(r"\.innerHTML\s*=").is_match(line))
            {
                continue;
            }
            let ii = i as isize;
            let context = join_range(&lines, (ii - 3).max(0), ii + 5);
            let safe_script = jre!(r"\.toString\(\)").is_match(&context)
                || jre!(r"IIFE|function\s*\(").is_match(&context);
            let static_string =
                jre!(r#"dangerouslySetInnerHTML.*__html:\s*['"`]"#).is_match(&context);
            let from_props =
                jre!(r"props\.|children|content|html|body|text|message", "i").is_match(&context);
            let from_fetch =
                jre!(r"data\.|response\.|result\.|await|fetch", "i").is_match(&context);
            let from_params = jre!(r"searchParams|query|params|req\.", "i").is_match(&context);
            let label = if from_params {
                "dangerouslySetInnerHTML from URL/request params (HIGH RISK)"
            } else if from_fetch {
                "dangerouslySetInnerHTML from fetched data (MEDIUM RISK)"
            } else if from_props {
                "dangerouslySetInnerHTML from props (trace source)"
            } else if safe_script || static_string {
                "dangerouslySetInnerHTML with static/safe content (weak candidate)"
            } else {
                "dangerouslySetInnerHTML (classify source)"
            };
            out.push(CandidateMatch::new("dangerous-html", &[line_no(i)], context, label));
        }
        out
    }
}
