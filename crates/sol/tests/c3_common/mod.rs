// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the C3 parity and review tests share.

use std::path::PathBuf;

/// Every instance of `id`, as sorted (file, line) pairs; a line may repeat,
/// since C3's tests assert counts.
pub fn instances(json: &[u8], root: &std::path::Path, id: &str) -> Vec<(String, u64)> {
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
        let file = span["file_name"].as_str().unwrap_or_default();
        let file = PathBuf::from(file);
        // Paths come relative to the working directory or absolute.
        let file = file
            .strip_prefix(root)
            .or_else(|_| file.strip_prefix("testdata-c3"))
            .unwrap_or(&file)
            .to_string_lossy()
            .into_owned();
        out.push((file, span["line_start"].as_u64().unwrap_or_default()));
    }
    out.sort();
    out
}

/// Review cases: (file name, source, lint ID, lines where C3 reports).
#[allow(dead_code)]
pub type Case<'a> = (&'a str, &'a str, &'a str, &'a [u64]);

/// Writes each review case to `dir` and lints it as a scan lints it (the
/// syntax-level lints when the run fails), then checks the lint's lines.
/// Only the review tests use it.
#[allow(dead_code)]
pub fn check(dir: &std::path::Path, cases: &[Case<'_>]) {
    use isonomic_audit_sol::host::config::lint::Severity;
    use isonomic_audit_sol::run::{Options, lint, lint_syntax};

    std::fs::create_dir_all(dir).unwrap();
    let root = dir.canonicalize().unwrap();
    let mut failures = Vec::new();
    for (name, source, id, want) in cases {
        let file = dir.join(name);
        std::fs::write(&file, source).unwrap();
        let mut options = Options::new(root.clone());
        options.severity = Some(vec![Severity::High, Severity::Med, Severity::Low, Severity::Info]);
        let mut output = lint(std::slice::from_ref(&file), &options);
        if output.error.is_some() {
            output = lint_syntax(&[file], &options);
        }
        let got: Vec<u64> =
            instances(&output.json, &root, id).into_iter().map(|(_, l)| l).collect();
        if got != *want {
            failures.push(format!("{id} on {name}: want {want:?}, got {got:?}"));
        }
    }
    let _ = std::fs::remove_dir_all(dir);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
