// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: AGPL-3.0-only

//! What the C4 parity and case tests share.

use std::path::{Path, PathBuf};

use isonomic_audit_sol::host::config::lint::Severity;
use isonomic_audit_sol::run::{Options, Output, lint, lint_syntax};

/// Every instance of `id`, as sorted (file, line) pairs; a line may
/// repeat, since C4 can report one place more than once.
pub fn instances(json: &[u8], root: &Path, id: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(json).lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        if v["code"]["code"].as_str() != Some(id) {
            continue;
        }
        let spans = v["spans"].as_array().cloned().unwrap_or_default();
        let Some(span) = spans.iter().find(|s| s["is_primary"].as_bool() == Some(true)) else {
            continue;
        };
        let file = PathBuf::from(span["file_name"].as_str().unwrap_or_default());
        let file =
            file.strip_prefix(root).or_else(|_| file.strip_prefix("testdata-c4")).unwrap_or(&file);
        let file = file.to_string_lossy().into_owned();
        out.push((file, span["line_start"].as_u64().unwrap_or_default()));
    }
    out.sort();
    out
}

/// A lint run's output, and whether it had to fall back.
pub struct Run {
    pub output: Output,
    /// Why C1 rejected the files, when the run fell back to the
    /// syntax-level lints.
    pub rejected: Option<String>,
}

/// Lints `files` under `root` as a scan does, with every severity on and
/// the ports installed; a run that fails falls back to the syntax-level
/// lints.
pub fn run(root: &Path, files: &[PathBuf]) -> Run {
    isonomic_audit_sol_extra::install();
    let mut options = Options::new(root.to_path_buf());
    options.severity = Some(vec![
        Severity::High,
        Severity::Med,
        Severity::Low,
        Severity::Info,
        Severity::Gas,
        Severity::CodeSize,
    ]);
    let output = lint(files, &options);
    match output.error {
        Some(rejected) => Run { output: lint_syntax(files, &options), rejected: Some(rejected) },
        None => Run { output, rejected: None },
    }
}

/// Why `run` differs from what the case expects of it: an error in the run
/// it reports from, or a fallback the case does not expect (or the reverse),
/// so that a case expecting nothing cannot pass on a run that failed.
pub fn run_problem(run: &Run, may_fall_back: bool) -> Option<String> {
    if let Some(error) = &run.output.error {
        return Some(format!("the run failed: {error}"));
    }
    match (&run.rejected, may_fall_back) {
        (Some(rejected), false) => Some(format!("C1 rejected the files: {rejected}")),
        (None, true) => Some("C1 accepted files the case expects it to reject".to_owned()),
        _ => None,
    }
}
