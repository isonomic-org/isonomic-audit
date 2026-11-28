// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Paths joined from request-shaped values: `Path::join` replaces the base
//! when the argument is absolute and keeps `..`, so input here escapes the
//! intended directory unless it is checked.

use super::skip_rust_path;
use crate::prelude::*;

pub struct RsPathJoinInput;

impl Matcher for RsPathJoinInput {
    fn slug(&self) -> &str {
        "rs-path-join-input"
    }
    fn description(&self) -> &str {
        "Rust path joins and path builds from input-shaped values"
    }
    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }
    fn file_patterns(&self) -> &[&str] {
        &["**/*.rs"]
    }
    fn examples(&self) -> &[&str] {
        &[
            "let full = root.join(&req.path);",
            "let p = base_dir.join(file_name);",
            "dir.join(params.name.as_str())",
            "let p = PathBuf::from(format!(\"{}/{}\", root, name));",
            "Path::new(&query.file)",
            "let target = data_dir.join(msg.relative_path);",
        ]
    }
    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if skip_rust_path(file_path) {
            return Vec::new();
        }
        const INPUT: &str =
            r"(?:req|request|params|query|body|payload|msg|message|input|args|form|user|upload)\b";
        const NAMEY: &str =
            r"(?:file_?name|filename|rel(?:ative)?_?path|user_?path|key|name|path)\b";
        regex_matcher(
            "rs-path-join-input",
            &[
                (
                    jre_dyn!(format!(r"\.join\s*\(\s*&?\s*{INPUT}"), ""),
                    "join with a request-shaped value",
                ),
                (
                    jre_dyn!(format!(r"\.join\s*\(\s*&?\s*(?:[a-z_]+\.)?{NAMEY}"), ""),
                    "join with a name-like value",
                ),
                (
                    jre!(r"\b(?:PathBuf|Path)::(?:from|new)\s*\(\s*&?\s*format!\s*\("),
                    "path built with format!",
                ),
                (
                    jre_dyn!(format!(r"\b(?:PathBuf|Path)::(?:from|new)\s*\(\s*&?\s*{INPUT}"), ""),
                    "path from a request-shaped value",
                ),
            ],
            content,
        )
    }
}
