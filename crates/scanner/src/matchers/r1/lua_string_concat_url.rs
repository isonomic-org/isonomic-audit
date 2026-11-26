// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/lua-string-concat-url.ts`.
// generated

use crate::prelude::*;

pub struct LuaStringConcatUrl;

impl Matcher for LuaStringConcatUrl {
    fn slug(&self) -> &str {
        "lua-string-concat-url"
    }

    fn description(&self) -> &str {
        "Lua URL construction via string concatenation — SSRF risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.lua"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "local url = \"https://api.example.com/\" .. user_path",
            "local target = \"http://internal.svc/v1/\" .. ngx.var.arg_id",
            "local endpoint = path .. \"https://upstream.local/data\"",
            "local res = ngx.location.capture(\"/proxy/\" .. backend_id)",
            "request_uri = \"/api/\" .. tenant_id .. \"/users\"",
            "local u = base .. \"https://service\" .. suffix",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.lua$|_spec\.lua$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "lua-string-concat-url",
            &[
                (jre!(r#"["']https?:\/\/.*\.\."#), "URL string concatenated with .."),
                (jre!(r#"\.\..*["']https?:\/\/"#), "String concatenated into URL"),
                (
                    jre!(r"ngx\.location\.capture\s*\(.*\.\."),
                    "ngx.location.capture with concatenation",
                ),
                (jre!(r"request_uri\s*=.*\.\."), "request_uri built via concatenation"),
            ],
            content,
        )
    }
}
