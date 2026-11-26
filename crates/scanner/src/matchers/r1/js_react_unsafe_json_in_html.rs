// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-react-unsafe-json-in-html.ts`.

use crate::prelude::*;

pub struct JsReactUnsafeJsonInHtml;

impl Matcher for JsReactUnsafeJsonInHtml {
    fn slug(&self) -> &str {
        "unsafe-json-in-html"
    }

    fn description(&self) -> &str {
        "JSON.stringify into dangerouslySetInnerHTML or script tags — </script> injection risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{tsx,jsx,ts,js}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["react"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "<div dangerouslySetInnerHTML={{ __html: JSON.stringify(data) }} />",
            "return <script dangerouslySetInnerHTML={{ __html: 'window.__DATA__ = ' + JSON.stringify(state) }} />",
            "const html = '<script>window.X = ' + JSON.stringify(payload) + '</script>'",
            "return (\n  <script>\n    {'window.STATE = ' + JSON.stringify(state)}\n  </script>\n)",
            "const json = JSON.stringify(props);\nreturn <div dangerouslySetInnerHTML={{ __html: json }} />",
            "import { safeJsonStringify } from './util';\nconst payload = JSON.stringify(state);\nreturn <script dangerouslySetInnerHTML={{ __html: 'window.X = ' + payload }} />",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let uses_safe = jre!(r"safeJsonStringify").is_match(content);
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let has_json = jre!(r"JSON\.stringify").is_match(line);
            let has_dangerous = jre!(r"dangerouslySetInnerHTML").is_match(line);
            let context = around(&lines, i, 3, 3);
            let ctx_json = jre!(r"JSON\.stringify").is_match(&context);
            let ctx_dangerous = jre!(r"dangerouslySetInnerHTML").is_match(&context);
            let ctx_script = jre!(r"<script").is_match(&context);
            if has_json && (ctx_dangerous || ctx_script) {
                let label = if uses_safe {
                    "JSON.stringify near HTML injection point (safeJsonStringify in scope — verify usage)"
                } else {
                    "JSON.stringify into dangerouslySetInnerHTML/script — use safeJsonStringify to escape </script>"
                };
                out.push(hit("unsafe-json-in-html", &lines, i, label));
            } else if has_dangerous && ctx_json {
                let label = if uses_safe {
                    "dangerouslySetInnerHTML with JSON data (safeJsonStringify in scope)"
                } else {
                    "dangerouslySetInnerHTML with JSON.stringify — XSS via </script> in data"
                };
                out.push(hit("unsafe-json-in-html", &lines, i, label));
            }
        }
        out
    }

}
