// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `deps` and `sizes`.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

/// The dependency allow-list of the spec's section 5.9. A new entry needs a
/// line in its pull request saying why.
const ALLOWED: &[&str] = &[
    "serde",
    "serde_json",
    "toml",
    "regex",
    "globset",
    "ignore",
    "sha2",
    "sha1",
    "clap",
    "tokio",
    "reqwest",
    "async-trait",
    "thiserror",
    "anyhow",
    "time",
    "rand",
    "tracing",
    "tempfile",
    "unicode-normalization",
    "isonomic-model-protocol",
    "solar-compiler",
    "solar-lint",
    "alloy-primitives",
    "heck",
    "syn",
    "proc-macro2",
    "semver",
];

/// Allowed only as dev-dependencies.
const TEST_ONLY: &[&str] = &["proptest", "insta", "assert_cmd"];

const MAX_BYTES: u64 = 20 * 1024;
const CHECKED: &[&str] = &["rs", "md", "toml", "yml", "yaml", "json"];
const SKIPPED: &[&str] = &["target", ".git", "node_modules"];

pub fn deps() -> Result<(), String> {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .output()
        .map_err(|error| error.to_string())?;
    let metadata: Value =
        serde_json::from_slice(&output.stdout).map_err(|error| error.to_string())?;
    let packages = metadata["packages"].as_array().cloned().unwrap_or_default();
    let ours: Vec<&str> = packages.iter().filter_map(|p| p["name"].as_str()).collect();
    let mut problems = Vec::new();
    for package in &packages {
        let name = package["name"].as_str().unwrap_or_default();
        for dep in package["dependencies"].as_array().into_iter().flatten() {
            let dep_name = dep["name"].as_str().unwrap_or_default();
            let dev = dep["kind"].as_str() == Some("dev");
            let allowed = ours.contains(&dep_name)
                || ALLOWED.contains(&dep_name)
                || (dev && TEST_ONLY.contains(&dep_name));
            if !allowed {
                problems.push(format!("{name} may not depend on {dep_name}"));
            }
        }
    }
    if problems.is_empty() { Ok(()) } else { Err(problems.join("\n")) }
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if !SKIPPED.iter().any(|skip| entry.file_name() == *skip) {
                walk(&path, out);
            }
        } else {
            out.push(path);
        }
    }
}

pub fn sizes() -> Result<(), String> {
    let mut files = Vec::new();
    walk(Path::new("."), &mut files);
    let mut problems = Vec::new();
    for path in files {
        let checked =
            path.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| CHECKED.contains(&ext));
        let bytes = std::fs::metadata(&path).map_or(0, |meta| meta.len());
        if checked && bytes > MAX_BYTES {
            problems.push(format!("{} is {bytes} bytes; the limit is {MAX_BYTES}", path.display()));
        }
    }
    if problems.is_empty() { Ok(()) } else { Err(problems.join("\n")) }
}

/// The reusable workflow inlines `action/install.sh` so that a caller's pin
/// covers it; both of its copies must match the file line for line.
pub fn ci() -> Result<(), String> {
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    let script = read("action/install.sh")?;
    let workflow = read(".github/workflows/audit.yml")?;
    let lines: Vec<&str> = workflow.lines().map(str::trim).collect();
    let want: Vec<&str> = script.lines().map(str::trim).collect();
    let copies = lines.windows(want.len()).filter(|w| *w == want.as_slice()).count();
    if copies == 2 {
        Ok(())
    } else {
        Err(format!(
            ".github/workflows/audit.yml holds {copies} exact copies of action/install.sh, expected 2"
        ))
    }
}
