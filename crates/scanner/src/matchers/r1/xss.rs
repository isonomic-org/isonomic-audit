// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/xss.ts`.
// generated

use crate::prelude::*;

pub struct Xss;

impl Matcher for Xss {
    fn slug(&self) -> &str {
        "xss"
    }

    fn description(&self) -> &str {
        "Unsafe innerHTML, dangerouslySetInnerHTML, template injection patterns"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx,html,ejs,hbs}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "<div dangerouslySetInnerHTML={{ __html: x }} />",
            "el.innerHTML = userInput;",
            "node.outerHTML = data;",
            "document.write(payload);",
            "const html = `<p>${value}</p>`;",
            "<div v-html=\"raw\" />",
            "<span [innerHTML]=\"bound\"></span>",
        ]
    }

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        regex_matcher(
            "xss",
            &[
                (jre!(r"dangerouslySetInnerHTML"), "dangerouslySetInnerHTML"),
                (jre!(r"\.innerHTML\s*="), "innerHTML assignment"),
                (jre!(r"\.outerHTML\s*="), "outerHTML assignment"),
                (jre!(r"document\.write\s*\("), "document.write"),
                (
                    jre!(r"\$\{[^}]{0,200}\}.{0,120}<\/?\w+>|<\w+[^>]{0,200}\$\{"),
                    "template literal in HTML",
                ),
                (jre!(r"v-html\s*="), "Vue v-html directive"),
                (jre!(r"\[innerHTML\]\s*="), "Angular innerHTML binding"),
            ],
            content,
        )
    }
}
