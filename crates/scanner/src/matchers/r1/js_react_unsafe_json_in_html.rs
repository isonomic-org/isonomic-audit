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
        // PORT-PENDING: statement const usesSafe = /safeJsonStringify/.tes
        let _ = (content, file_path);
        Vec::new()
    }
}
