// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/lua-shared-dict-poisoning.ts`.
// generated

use crate::prelude::*;

pub struct LuaSharedDictPoisoning;

impl Matcher for LuaSharedDictPoisoning {
    fn slug(&self) -> &str {
        "lua-shared-dict-poisoning"
    }

    fn description(&self) -> &str {
        "Writes to ngx.shared dictionaries — cross-worker cache poisoning risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.lua"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "ngx.shared.cache:set(key, value)",
            "ngx.shared.ratelimit:add(client_ip, 1, 60)",
            "ngx.shared.tokens:replace(\"token_\" .. user_id, payload)",
            "ngx.shared.counters:incr(metric, 1)",
            "local ok, err = ngx.shared.sessions:set(sid, data, 3600)",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.lua$|_spec\.lua$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "lua-shared-dict-poisoning",
            &[
                (
                    jre!(r"ngx\.shared\.\w+:set\s*\("),
                    "ngx.shared dict :set() (verify key not request-derived)",
                ),
                (jre!(r"ngx\.shared\.\w+:add\s*\("), "ngx.shared dict :add()"),
                (jre!(r"ngx\.shared\.\w+:replace\s*\("), "ngx.shared dict :replace()"),
                (jre!(r"ngx\.shared\.\w+:incr\s*\("), "ngx.shared dict :incr()"),
            ],
            content,
        )
    }
}
