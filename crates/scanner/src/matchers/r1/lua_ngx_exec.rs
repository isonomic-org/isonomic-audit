// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/lua-ngx-exec.ts`.
// generated

use crate::prelude::*;

pub struct LuaNgxExec;

impl Matcher for LuaNgxExec {
    fn slug(&self) -> &str {
        "lua-ngx-exec"
    }

    fn description(&self) -> &str {
        "Lua ngx.exec/ngx.redirect/os.execute/io.popen with dynamic content"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.lua"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "ngx.exec(\"/internal/\" .. user_path)",
            "ngx.redirect(\"https://example.com/\" .. target)",
            "os.execute(\"rm -rf \" .. dir)",
            "local fh = io.popen(cmd)",
            "local res = ngx.location.capture(\"/proxy\")",
            "ngx.exec(\"@upstream\")",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.lua$|_spec\.lua$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "lua-ngx-exec",
            &[
                (jre!(r"ngx\.exec\s*\("), "ngx.exec (internal redirect)"),
                (jre!(r"ngx\.redirect\s*\("), "ngx.redirect (external redirect)"),
                (jre!(r"os\.execute\s*\("), "os.execute (shell command)"),
                (jre!(r"io\.popen\s*\("), "io.popen (shell command)"),
                (jre!(r"ngx\.location\.capture\s*\("), "ngx.location.capture (subrequest)"),
            ],
            content,
        )
    }
}
