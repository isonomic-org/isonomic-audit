// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Every direct-mode file source against a scripted git history: diff of
//! a ref and a range, staged, working tree with untracked files, the
//! explicit list and the list file; the ignore filter and --no-ignore.

use std::fs;
use std::path::Path;
use std::process::Command;

use isonomic_audit_pipeline::{FileSources, resolve_files};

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

fn write(root: &Path, f: &str, body: &str) {
    let p = root.join(f);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

/// base: a.ts, b.ts, gone.ts. second commit: edit a.ts, add c.ts and
/// c.test.ts, delete gone.ts. Then staged d.ts, unstaged edit to b.ts,
/// untracked e.ts and an ignored dist/x.js.
fn history() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    git(r, &["init", "-q"]);
    write(r, "a.ts", "1");
    write(r, "b.ts", "1");
    write(r, "gone.ts", "1");
    write(r, ".gitignore", "ignored.ts\n");
    git(r, &["add", "."]);
    git(r, &["commit", "-q", "-m", "base"]);
    git(r, &["tag", "base"]);
    write(r, "a.ts", "2");
    write(r, "c.ts", "1");
    write(r, "src/c.test.ts", "1");
    fs::remove_file(r.join("gone.ts")).unwrap();
    git(r, &["add", "-A"]);
    git(r, &["commit", "-q", "-m", "second"]);
    write(r, "d.ts", "1");
    git(r, &["add", "d.ts"]);
    write(r, "b.ts", "2");
    write(r, "e.ts", "1");
    write(r, "dist/x.js", "1");
    write(r, "ignored.ts", "1");
    d
}

fn resolve(root: &Path, s: FileSources) -> (Vec<String>, String) {
    let r = resolve_files(root, &root.join(".isonomic-audit/data"), &s).unwrap();
    let mut v = r.file_paths;
    v.sort();
    (v, r.source_label)
}

#[test]
fn diff_of_a_ref_and_a_range() {
    let d = history();
    let (v, label) =
        resolve(d.path(), FileSources { diff: Some("base".into()), ..Default::default() });
    // The working tree counts against a single ref; deletions do not.
    assert_eq!(v, ["a.ts", "b.ts", "c.ts", "d.ts"]);
    assert_eq!(label, "git-diff:base");
    let (v, _) =
        resolve(d.path(), FileSources { diff: Some("base..HEAD".into()), ..Default::default() });
    assert_eq!(v, ["a.ts", "c.ts"], "the test file is ignored");
    let (v, _) = resolve(
        d.path(),
        FileSources { diff: Some("base..HEAD".into()), no_ignore: true, ..Default::default() },
    );
    assert_eq!(v, ["a.ts", "c.ts", "src/c.test.ts"]);
}

#[test]
fn staged_and_working() {
    let d = history();
    let (v, label) = resolve(d.path(), FileSources { diff_staged: true, ..Default::default() });
    assert_eq!((v, label.as_str()), (vec!["d.ts".to_owned()], "git-diff:staged"));
    let (v, label) = resolve(d.path(), FileSources { diff_working: true, ..Default::default() });
    // Unstaged changes plus untracked files that .gitignore keeps; dist/ is IGNORE_DIRS.
    assert_eq!(v, ["b.ts", "e.ts"]);
    assert_eq!(label, "git-diff:working");
}

#[test]
fn explicit_lists() {
    let d = history();
    let r = d.path();
    let files = vec![
        "./a.ts".into(),
        "a.ts".into(),
        "missing.ts".into(),
        "../x".into(),
        r.join("c.ts").to_string_lossy().into_owned(),
        "dist/x.js".into(),
        "src".into(),
    ];
    let (v, label) = resolve(r, FileSources { files, ..Default::default() });
    assert_eq!((v, label.as_str()), (vec!["a.ts".to_owned(), "c.ts".to_owned()], "files:cli"));

    let list = r.join("list.txt");
    fs::write(&list, "b.ts\n\n  e.ts  \nnope.ts\n").unwrap();
    let from = list.to_string_lossy().into_owned();
    let (v, label) =
        resolve(r, FileSources { files_from: Some(from.clone()), ..Default::default() });
    assert_eq!(v, ["b.ts", "e.ts"]);
    assert_eq!(label, format!("files-from:{from}"));
    let e = resolve_files(
        r,
        r,
        &FileSources { files_from: Some("/no/such".into()), ..Default::default() },
    )
    .unwrap_err();
    assert_eq!(e, "--files-from: file not found: /no/such");
}

#[test]
fn git_errors_and_option_refs() {
    let d = history();
    let e = resolve_files(
        d.path(),
        d.path(),
        &FileSources { diff: Some("nosuchref".into()), ..Default::default() },
    )
    .unwrap_err();
    assert!(e.starts_with("git diff --name-only --diff-filter=AMRC nosuchref -- failed"), "{e}");
    let e = resolve_files(
        d.path(),
        d.path(),
        &FileSources { diff: Some("--output=x".into()), ..Default::default() },
    )
    .unwrap_err();
    assert!(e.contains("not a ref or range"), "{e}");
    assert!(!d.path().join("x").exists());
}

#[cfg(unix)]
#[test]
fn symlink_out_of_root_is_dropped() {
    let d = history();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.ts"), "x").unwrap();
    std::os::unix::fs::symlink(outside.path().join("secret.ts"), d.path().join("link.ts")).unwrap();
    let (v, _) = resolve(
        d.path(),
        FileSources { files: vec!["link.ts".into(), "a.ts".into()], ..Default::default() },
    );
    assert_eq!(v, ["a.ts"]);
}
