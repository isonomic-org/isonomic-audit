// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/rce.ts`.
// generated

use crate::prelude::*;

pub struct Rce;

impl Matcher for Rce {
    fn slug(&self) -> &str {
        "rce"
    }

    fn description(&self) -> &str {
        "exec, spawn, eval, Function constructor with potential user input"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "child_process.exec(cmd);",
            "exec(`ls ${dir}`);",
            "execSync(\"whoami\");",
            "spawn(\"sh\", [\"-c\", cmd]);",
            "spawnSync(\"git\", [\"status\"]);",
            "eval(userInput);",
            "new Function(\"return \" + body)();",
            "const cp = require(\"child_process\");",
            "import { exec } from \"child_process\";",
            "vm.runInNewContext(code, ctx);",
            "vm.runInThisContext(snippet);",
        ]
    }

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        regex_matcher(
            "rce",
            &[
                (jre!(r"child_process.*exec\s*\("), "child_process exec"),
                (jre!(r#"\bexec\s*\(\s*[`'"]"#), "exec with string"),
                (jre!(r"\bexecSync\s*\("), "execSync"),
                (jre!(r"\bspawn\s*\("), "spawn"),
                (jre!(r"\bspawnSync\s*\("), "spawnSync"),
                (jre!(r"\beval\s*\("), "eval"),
                (jre!(r"new\s+Function\s*\("), "new Function()"),
                (jre!(r#"require\s*\(\s*['"]child_process['"]"#), "child_process import"),
                (jre!(r#"from\s+['"]child_process['"]"#), "child_process import"),
                (jre!(r"vm\.runIn(New|This)Context\s*\("), "vm context execution"),
            ],
            content,
        )
    }
}
