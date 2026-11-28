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
        if jre!(r"_test\.lua$|_spec\.lua$").is_match(file_path) {
            return Vec::new();
        }
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let has_url_regex = (jre!(r"ngx\.re\.match\s*\(").is_match(line)
                && jre!(r"https?|host|domain|\.com|\.sh").is_match(line))
                || (jre!(r"string\.(match|find)\s*\(").is_match(line)
                    && jre!(r"https?|host|domain").is_match(line));
            let greedy = jre!(r"\.\+|\.\*|%.+").is_match(line);
            if has_url_regex || (greedy && jre!(r"url|host|domain|redirect", "i").is_match(line)) {
                let label = if has_url_regex {
                    "URL/host validation regex (verify not bypassable)"
                } else {
                    "Greedy pattern in URL/host context"
                };
                out.push(hit("lua-regex-bypass", &lines, i, label));
            }
        }
        out
    }
}
