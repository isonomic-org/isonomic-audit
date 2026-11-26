// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/postmessage-origin.ts`.

use crate::prelude::*;

pub struct PostmessageOrigin;

impl Matcher for PostmessageOrigin {
    fn slug(&self) -> &str {
        "postmessage-origin"
    }

    fn description(&self) -> &str {
        "postMessage handlers without origin validation — XSS via malicious parent frame"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "window.addEventListener(\"message\", (event) => {\n  document.body.innerHTML = event.data;\n});",
            "window.addEventListener('message', handleMsg);",
            "iframe.onmessage = (e) => {\n  console.log(e.data);\n};",
            "frame.onmessage = function (e) { dispatch(e.data); };",
            "addEventListener(\"message\", function (event) {\n  if (event.origin !== \"https://trusted.example\") return;\n  doStuff(event.data);\n});",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        if !jre!(r"addEventListener.*message|onmessage").is_match(content) {
            return Vec::new();
        }
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if jre!(r#"addEventListener\s*\(\s*['"]message['"]"#).is_match(line)
                || jre!(r"\.onmessage\s*=").is_match(line)
            {
                let window = span(&lines, i, i + 10);
                let checked =
                    jre!(r"event\.origin|\.origin\s*[!=]==?|origin.*check|validat.*origin")
                        .is_match(&window);
                let label = if checked {
                    "postMessage handler with origin check (verify strictness)"
                } else {
                    "postMessage handler WITHOUT origin validation"
                };
                out.push(hit_win("postmessage-origin", &lines, i, 1, 5, label));
            }
        }
        out
    }
}
