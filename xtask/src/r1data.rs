// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `cargo xtask r1-data <R1 checkout> [--full]` (docs/parity.md).
//!
//! Builds the data-directory fixtures the core parity test reads, from the
//! data directory R1 keeps in its own checkout at the pin:
//!
//! - `raw/`: records exactly as R1 wrote them (a chosen subset, with names
//!   and people replaced by text substitution only, so the bytes are still
//!   R1's layout);
//! - `rewritten/`: `raw/` after R1's own core loaded and wrote every record
//!   once;
//! - `fixed/`: `rewritten/` after a second R1 pass, R1's fixed point.
//!
//! `--full` uses every record unchanged and writes under `target/`, for a
//! local run of the gate; that output is never committed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const OUT: &str = "crates/core/tests/fixtures/r1-data";
const FULL_OUT: &str = "target/r1-data-full";
const PROJECT: &str = "r1scan";

/// Records chosen to cover every field the data directory uses. `{own}`
/// stands for R1's own package directory.
const CHOSEN: &[&str] = &[
    "packages/scanner/src/matchers/error-message-leak.ts.json",
    "packages/scanner/src/matchers/github-workflow-security.ts.json",
    "packages/{own}/src/sandbox/state.ts.json",
    "packages/scanner/src/matchers/go-chi-route.ts.json",
    "packages/scanner/src/matchers/erl-cowboy-handler.ts.json",
    "packages/scanner/src/matchers/gcp-cloud-function.ts.json",
    "packages/scanner/src/matchers/tf-module-unpinned.ts.json",
    "packages/scanner/src/matchers/lambda-aws-handler.ts.json",
    "packages/scanner/src/matchers/go-buffalo-route.ts.json",
    "packages/scanner/src/matchers/php-drupal-controller.ts.json",
    "packages/scanner/src/matchers/android-manifest-export.ts.json",
    ".github/workflows/ci.yml.json",
];

/// Text substitutions that keep outside names out of this repository. The
/// project's own name is built at run time from its parts.
fn substitutions() -> Vec<(String, String)> {
    let own = ["deep", "sec"].concat();
    let mut subs = vec![
        (own.to_uppercase(), PROJECT.to_uppercase()),
        (format!("D{}", &own[1..]), "R1scan".to_owned()),
        (own, PROJECT.to_owned()),
    ];
    for (from, to) in [
        ("clau", "de", "modela"),
        ("anthr", "opic", "vendora"),
        ("cod", "ex", "agentb"),
        ("open", "ai", "vendorb"),
        ("ver", "cel", "hosta"),
        ("op", "us", "tier1"),
        ("son", "net", "tier2"),
        ("gp", "t", "mdl"),
    ]
    .map(|(a, b, to)| (format!("{a}{b}"), to))
    {
        let mut cap = from.clone();
        cap[..1].make_ascii_uppercase();
        let mut cap_to = to.to_owned();
        cap_to[..1].make_ascii_uppercase();
        subs.push((from.to_uppercase(), to.to_uppercase()));
        subs.push((cap, cap_to));
        subs.push((from, to.to_owned()));
    }
    subs
}

fn sanitise(text: &str) -> String {
    let mut out = text.to_owned();
    // People: every committer's name and email becomes a placeholder.
    if let Ok(v) = serde_json::from_str::<Value>(text) {
        let committers = v["gitInfo"]["recentCommitters"].as_array().cloned().unwrap_or_default();
        for (i, c) in committers.iter().enumerate() {
            for (key, with) in
                [("email", format!("person{i}@example.com")), ("name", format!("Person {i}"))]
            {
                if let Some(s) = c[key].as_str().filter(|s| !s.is_empty()) {
                    out = out.replace(&format!("\"{s}\""), &format!("\"{with}\""));
                }
            }
        }
    }
    for (from, to) in substitutions() {
        out = out.replace(&from, &to);
    }
    out
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    for entry in fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))?.flatten() {
        let src = entry.path();
        let dst = to.join(entry.file_name());
        if src.is_dir() {
            fs::create_dir_all(&dst).map_err(|e| e.to_string())?;
            copy_tree(&src, &dst)?;
        } else {
            fs::copy(&src, &dst).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn r1_pass(r1: &Path, stage: &Path, project: &str) -> Result<(), String> {
    let tsx = r1.join("node_modules/.bin/tsx");
    let driver = std::path::absolute("xtask/r1/rewrite.mts").map_err(|e| e.to_string())?;
    let core = r1.join("packages/core/src/index.ts");
    let status = Command::new(&tsx)
        .arg(&driver)
        .arg(&core)
        .arg(project)
        .current_dir(stage)
        .status()
        .map_err(|e| {
            format!("{}: {e} (run the R1 checkout's package install first)", tsx.display())
        })?;
    if status.success() { Ok(()) } else { Err(format!("R1 rewrite failed in {}", stage.display())) }
}

fn list_records(dir: &Path, prefix: &str, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        if entry.path().is_dir() {
            list_records(&entry.path(), &rel, out);
        } else if name.ends_with(".json") {
            out.push(rel);
        }
    }
}

pub fn run(args: &[String]) -> Result<(), String> {
    let r1 =
        PathBuf::from(args.first().ok_or("usage: cargo xtask r1-data <R1 checkout> [--full]")?);
    let r1 = std::path::absolute(&r1).map_err(|e| e.to_string())?;
    let full = args.iter().any(|a| a == "--full");
    let own = ["deep", "sec"].concat();
    let source = r1.join(format!(".{own}/data/{own}/files"));
    let out = PathBuf::from(if full { FULL_OUT } else { OUT });
    let project = if full { own.as_str() } else { PROJECT };
    let _ = fs::remove_dir_all(&out);

    let mut records = Vec::new();
    if full {
        list_records(&source, "", &mut records);
    } else {
        records.extend(CHOSEN.iter().map(|s| s.replace("{own}", &own)));
    }
    let raw_files = out.join("raw/data").join(project).join("files");
    for rel in &records {
        let text = fs::read_to_string(source.join(rel)).map_err(|e| format!("{rel}: {e}"))?;
        let (dest_rel, text) =
            if full { (rel.clone(), text) } else { (sanitise(rel), sanitise(&text)) };
        let dest = raw_files.join(dest_rel);
        fs::create_dir_all(dest.parent().unwrap_or(Path::new("."))).map_err(|e| e.to_string())?;
        fs::write(&dest, text).map_err(|e| e.to_string())?;
    }
    for (from, to) in [("raw", "rewritten"), ("rewritten", "fixed")] {
        let dst = out.join(to);
        fs::create_dir_all(&dst).map_err(|e| e.to_string())?;
        copy_tree(&out.join(from), &dst)?;
        r1_pass(&r1, &dst, project)?;
    }
    println!("wrote {} records to {}", records.len(), out.display());
    Ok(())
}
