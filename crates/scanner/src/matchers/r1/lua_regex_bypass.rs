// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/lua-regex-bypass.ts`.

use crate::prelude::*;

pub struct LuaRegexBypass;

impl Matcher for LuaRegexBypass {
    fn slug(&self) -> &str {
        "lua-regex-bypass"
    }

    fn description(&self) -> &str {
        "Lua regex patterns validating URLs/hosts — potential bypass via greedy wildcards"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.lua"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "local m = ngx.re.match(host, \"^https://api\\\\.example\\\\.com\")",
            "if string.match(target, \"^https://trusted\") then end",
            "local ok = string.find(host, \"internal.host\")",
            "local valid_url = host:match(\".+%.example%.com$\")",
            "if redirect_target:match(\".*allowed.com.*\") then end",
            "local ok = ngx.re.match(host, \"https?://[^/]+\\\\.com$\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
