// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `scan` direct mode: only the named files are scanned, the summary holds
//! matcher slugs and counts and no path, an empty diff still writes a
//! summary, and the flag misuse errors.

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;

fn bin(cwd: &Path) -> Command {
    let mut c = Command::cargo_bin("isonomic-audit").unwrap();
    c.current_dir(cwd).env_remove("ISONOMIC_AUDIT_DATA_ROOT").env("NO_COLOR", "1");
    c
}

fn run(c: &mut Command) -> (i32, String) {
    let o = c.output().unwrap();
    let s = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    (o.status.code().unwrap_or(-1), s)
}

fn git(repo: &Path, args: &[&str]) {
    let ok = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

const SQL: &str = "const q = \"SELECT * FROM users WHERE id = \" + req.query.id;\ndb.query(q);\n";

fn repo() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("my-app");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/a.ts"), SQL).unwrap();
    fs::write(repo.join("src/b.ts"), "export const x = 1;\n").unwrap();
    fs::write(repo.join(".gitignore"), ".isonomic-audit/\nout/\n").unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "base"]);
    (d, repo)
}

#[test]
fn scans_the_diff_and_writes_counts_only() {
    let (_d, repo) = repo();
    fs::write(repo.join("src/c.ts"), SQL).unwrap();
    let (code, s) = run(bin(&repo).args(["scan", "--diff-working", "--summary-out", "out/s.md"]));
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Files: 1"), "{s}");
    let md = fs::read_to_string(repo.join("out/s.md")).unwrap();
    assert!(md.starts_with("### Isonomic Audit scan\n\n1 changed file(s) scanned, "), "{md}");
    assert!(md.contains("| Matcher | Candidates |"), "{md}");
    assert!(md.contains("| `"), "{md}");
    assert!(!md.contains("src/") && !md.contains("c.ts"), "{md}");
    // Only the changed file has a record.
    let files = repo.join(".isonomic-audit/data/my-app/files/src");
    assert!(files.join("c.ts.json").is_file());
    assert!(!files.join("a.ts.json").exists());
}

#[test]
fn an_empty_diff_writes_an_empty_summary() {
    let (_d, repo) = repo();
    let (code, s) = run(bin(&repo).args(["scan", "--diff", "HEAD", "--summary-out", "out/s.md"]));
    assert_eq!(code, 0, "{s}");
    let md = fs::read_to_string(repo.join("out/s.md")).unwrap();
    assert_eq!(md, "### Isonomic Audit scan\n\n0 changed file(s) scanned, 0 candidate(s).\n");
}

#[test]
fn flag_misuse_is_an_error() {
    let (_d, repo) = repo();
    let (code, s) = run(bin(&repo).args(["scan", "--diff", "HEAD", "--files", "src/a.ts"]));
    assert_ne!(code, 0);
    assert!(s.contains("Conflicting file sources"), "{s}");
    let (code, s) = run(bin(&repo).args(["scan", "--summary-out", "s.md"]));
    assert_ne!(code, 0);
    assert!(s.contains("--summary-out needs a direct-mode file source"), "{s}");
}
