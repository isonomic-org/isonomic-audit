// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `cargo xtask prompts <R1 checkout>` (docs/parity.md, "Prompts").
//!
//! Re-extracts R1's prompt data into `crates/agent/prompts/` and the
//! prompt-sample parity cases into
//! `crates/agent/tests/fixtures/prompt-samples/`, checking each case
//! against the sample R1 commits.

use std::process::Command;

pub fn run(args: &[String]) -> Result<(), String> {
    let Some(r1) = args.first() else {
        return Err("usage: cargo xtask prompts <R1 checkout>".into());
    };
    let abs = |p: &str| std::path::absolute(p).map_err(|e| e.to_string());
    let r1 = abs(r1)?;
    let tsx = r1.join("node_modules/.bin/tsx");
    let status = Command::new(&tsx)
        .arg(abs("xtask/r1/prompts.mts")?)
        .arg(&r1)
        .arg(abs("crates/agent/prompts")?)
        .arg(abs("crates/agent/tests/fixtures/prompt-samples")?)
        .current_dir(&r1)
        .status()
        .map_err(|e| {
            format!("{}: {e} (run the R1 checkout's package install first)", tsx.display())
        })?;
    if !status.success() {
        return Err("R1 prompt extraction failed".into());
    }
    let status = Command::new(&tsx)
        .arg(abs("xtask/r1/revalidate-prompts.mts")?)
        .arg(&r1)
        .arg(abs("crates/agent/prompts")?)
        .arg(abs("crates/agent/tests/fixtures/revalidate-samples")?)
        .current_dir(&r1)
        .status()
        .map_err(|e| format!("{}: {e}", tsx.display()))?;
    if !status.success() {
        return Err("R1 revalidation prompt extraction failed".into());
    }
    let status = Command::new(&tsx)
        .arg(abs("xtask/r1/triage-prompt.mts")?)
        .arg(&r1)
        .arg(abs("crates/agent/prompts")?)
        .arg(abs("crates/agent/tests/fixtures/triage-samples")?)
        .current_dir(&r1)
        .status()
        .map_err(|e| format!("{}: {e}", tsx.display()))?;
    if status.success() { Ok(()) } else { Err("R1 triage prompt extraction failed".into()) }
}

/// `cargo xtask repair-vectors <R1 checkout>`: rebuilds
/// `crates/agent/tests/vectors/repair.json` with the original JSON repair.
pub fn repair_vectors(args: &[String]) -> Result<(), String> {
    let Some(r1) = args.first() else {
        return Err("usage: cargo xtask repair-vectors <R1 checkout>".into());
    };
    let abs = |p: &str| std::path::absolute(p).map_err(|e| e.to_string());
    let r1 = abs(r1)?;
    let tsx = r1.join("node_modules/.bin/tsx");
    let status = Command::new(&tsx)
        .arg(abs("xtask/r1/repair-vectors.mts")?)
        .arg(&r1)
        .arg(abs("crates/agent/tests/vectors")?)
        .current_dir(&r1)
        .status()
        .map_err(|e| format!("{}: {e}", tsx.display()))?;
    if status.success() { Ok(()) } else { Err("repair vector generation failed".into()) }
}

/// `cargo xtask report-samples <R1 checkout>`: reruns R1's report, export
/// and metrics over `crates/report/tests/fixtures/report-samples/input`
/// and rewrites its `expected/`.
pub fn report_samples(args: &[String]) -> Result<(), String> {
    let Some(r1) = args.first() else {
        return Err("usage: cargo xtask report-samples <R1 checkout>".into());
    };
    let abs = |p: &str| std::path::absolute(p).map_err(|e| e.to_string());
    let r1 = abs(r1)?;
    let status = Command::new(r1.join("node_modules/.bin/tsx"))
        .arg(abs("xtask/r1/report-samples.mts")?)
        .arg(&r1)
        .arg(abs("crates/report/tests/fixtures/report-samples")?)
        .current_dir(&r1)
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() { Ok(()) } else { Err("R1 report samples failed".into()) }
}
