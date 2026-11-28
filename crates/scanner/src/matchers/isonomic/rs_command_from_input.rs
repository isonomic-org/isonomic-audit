// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Processes started from non-literal programs or arguments, and shell
//! invocations whose script is built at runtime.

use super::skip_rust_path;
use crate::prelude::*;

pub struct RsCommandFromInput;

impl Matcher for RsCommandFromInput {
    fn slug(&self) -> &str {
        "rs-command-from-input"
    }
    fn description(&self) -> &str {
        "Rust process spawns built from runtime values, and sh -c with built scripts"
    }
    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }
    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }
    fn examples(&self) -> &[&str] {
        &[
            "let out = Command::new(&tool_path).output()?;",
            "Command::new(\"sh\").arg(\"-c\").arg(script)",
            "Command::new(\"bash\").args([\"-c\", &cmd])",
            "cmd.arg(format!(\"--file={}\", name));",
            "tokio::process::Command::new(program)",
            ".args(user_args.split(' '))",
        ]
    }
    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if skip_rust_path(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "rs-command-from-input",
            &[
                (
                    jre!(r#"\bCommand::new\s*\(\s*[^")\s]"#),
                    "Command::new with a non-literal program",
                ),
                (
                    jre!(
                        r#"\bCommand::new\s*\(\s*"(?:sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh)"\s*\)"#
                    ),
                    "shell interpreter spawn",
                ),
                (jre!(r#"\.args?\s*\(\s*(?:&\s*)?format!\s*\("#), "argument built with format!"),
                (
                    jre!(r"\.args\s*\(\s*[A-Za-z_][\w.]*\s*\.\s*split"),
                    "arguments split from a string",
                ),
            ],
            content,
        )
    }
}
