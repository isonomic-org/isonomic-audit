// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/response-header-leak.ts`.
// generated

use crate::prelude::*;

pub struct ResponseHeaderLeak;

impl Matcher for ResponseHeaderLeak {
    fn slug(&self) -> &str {
        "response-header-leak"
    }

    fn description(&self) -> &str {
        "Response headers exposing internal infrastructure details"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx,lua,go,conf}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "res.setHeader(\"X-Powered-By\", \"Express\");",
            "app.set('x-powered-by', false);",
            "res.setHeader(\"Server\", \"nginx/1.21.0\");",
            "response.setHeader('server', 'apache');",
            "res.setHeader(\"X-Debug\", \"true\");",
            "res.setHeader(\"X-Internal-Trace\", id);",
            "res.setHeader(\"X-Trace-Id\", traceId);",
            "add_header server_version $server_version;",
            "add_header x-debug \"1\";",
            "ngx.header[\"x-debug-info\"] = \"yes\"",
            "w.Header().Set(\"X-Debug\", \"true\")",
            "w.Header().Set(\"Server\", \"Custom/1.0\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "response-header-leak",
            &[
                (jre!(r"x-powered-by", "i"), "X-Powered-By header"),
                (jre!(r#"setHeader\s*\(\s*['"]server['"]"#, "i"), "Server header set"),
                (jre!(r"x-debug|x-internal|x-trace-id", "i"), "Debug/internal header"),
                (
                    jre!(r"add_header.{0,40}server_version|add_header.{0,40}x-debug", "i"),
                    "Nginx debug header",
                ),
                (jre!(r#"ngx\.header\[['"]x-debug"#), "Lua debug response header"),
                (
                    jre!(
                        r#"w\.Header\(\)\.Set\s*\(\s*"X-Debug|w\.Header\(\)\.Set\s*\(\s*"Server""#
                    ),
                    "Go debug response header",
                ),
            ],
            content,
        )
    }
}
