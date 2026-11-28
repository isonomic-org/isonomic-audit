// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `cargo xtask scan-vectors <R1 checkout> [--extra=<dir>]...` (docs/parity.md).
//!
//! Rebuilds `fixtures/scan/` and `crates/scanner/tests/vectors/scan`
//! with R1's own scan at the pin. With `--extra`, the fixtures are left as
//! they are and the vectors (with R1's per-record details) go under
//! `target/scan-vectors/`, for a local run that is never committed.

use std::path::Path;
use std::process::Command;

pub fn run(args: &[String]) -> Result<(), String> {
    let Some(r1) = args.first() else {
        return Err("usage: cargo xtask scan-vectors <R1 checkout> [--extra=<dir>]...".into());
    };
    let r1 = std::path::absolute(r1).map_err(|e| e.to_string())?;
    let extras: Vec<&String> = args[1..].iter().filter(|a| a.starts_with("--extra=")).collect();
    let driver = std::path::absolute("xtask/r1/scan-vectors.mts").map_err(|e| e.to_string())?;
    let tsx = r1.join("node_modules/.bin/tsx");
    let mut cmd = Command::new(&tsx);
    cmd.arg(&driver).arg(&r1).arg(std::path::absolute("fixtures/scan").map_err(|e| e.to_string())?);
    if extras.is_empty() {
        cmd.arg(
            std::path::absolute("crates/scanner/tests/vectors/scan").map_err(|e| e.to_string())?,
        );
    } else {
        let out = std::path::absolute("target/scan-vectors").map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
        cmd.arg(out.join("cases")).arg(out.join("details")).arg("--no-fixtures");
        cmd.args(extras);
    }
    let status = cmd.current_dir(Path::new(&r1)).status().map_err(|e| {
        format!("{}: {e} (run the R1 checkout's package install first)", tsx.display())
    })?;
    if status.success() { Ok(()) } else { Err("R1 scan-vectors failed".into()) }
}
