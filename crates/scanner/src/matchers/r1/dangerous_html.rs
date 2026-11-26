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
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
