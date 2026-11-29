// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The changed lines of a run over a diff, from a real repository: a path
//! with a space, a repository whose config changes git's prefixes, and a
//! pure rename, which changes no line.

use std::fs;
use std::path::Path;
use std::process::Command;

use isonomic_audit_agent::prompt::blast_radius::changed_lines;
use isonomic_audit_pipeline::DiffBase;

fn git(root: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

fn write(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, text).unwrap();
}

const BODY: &str = "contract A {\n    function f() external {\n        x = 1;\n    }\n}\n";

/// A committed repository with `src/My Sale.sol` and `src/Old.sol`, then
/// `x = 1` changed to `x = 2` on line 3 of the first.
fn repo(config: &[(&str, &str)]) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    git(r, &["init", "-q"]);
    for (k, v) in config {
        git(r, &["config", k, v]);
    }
    write(r, "src/My Sale.sol", BODY);
    write(r, "src/Old.sol", &BODY.repeat(3));
    git(r, &["add", "."]);
    git(r, &["commit", "-q", "-m", "base"]);
    write(r, "src/My Sale.sol", &BODY.replace("x = 1", "x = 2"));
    d
}

#[test]
fn a_path_with_a_space_gets_its_lines() {
    let d = repo(&[]);
    let got = changed_lines(&DiffBase::Ref("HEAD".into()).hunks(d.path()).unwrap());
    assert_eq!(got.get("src/My Sale.sol"), Some(&vec![(3, 3)]), "{got:?}");
}

#[test]
fn repository_prefix_settings_are_overridden() {
    for config in [
        [("diff.mnemonicPrefix", "true"), ("core.quotePath", "true")],
        [("diff.noprefix", "true"), ("diff.relative", "true")],
    ] {
        let d = repo(&config);
        git(d.path(), &["add", "."]);
        for base in [DiffBase::Ref("HEAD".into()), DiffBase::Staged] {
            let got = changed_lines(&base.hunks(d.path()).unwrap());
            assert_eq!(got.get("src/My Sale.sol"), Some(&vec![(3, 3)]), "{config:?} {got:?}");
        }
    }
}

#[test]
fn a_pure_rename_changes_no_line() {
    let d = repo(&[("diff.renames", "false")]);
    git(d.path(), &["mv", "src/Old.sol", "src/New.sol"]);
    let got = changed_lines(&DiffBase::Staged.hunks(d.path()).unwrap());
    assert_eq!(got.get("src/New.sol"), Some(&vec![]), "{got:?}");
    assert!(!got.contains_key("src/Old.sol"));
}
