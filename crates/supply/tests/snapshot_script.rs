// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `xtask/advisories/snapshot.py` against a local crate database checkout
//! and a local archive, with no network: what it takes, what it leaves out
//! and why, the time it records, the checkouts it refuses, and that what
//! it writes is a snapshot `snapshot::load` accepts under its pin.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use isonomic_audit_supply::advisory::Ecosystem;
use isonomic_audit_supply::snapshot::load;
use serde_json::{Value, json};

/// 2026-12-05T00:00:00Z, the injected clock.
const NOW: &str = "1796428800";
const NOW_TEXT: &str = "2026-12-05T00:00:00Z";
/// The crate database's commit date, well before the clock.
const COMMIT_DATE: &str = "2026-12-01T10:00:00+00:00";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn data(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata").join(rel)
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .env("GIT_AUTHOR_DATE", COMMIT_DATE)
        .env("GIT_COMMITTER_DATE", COMMIT_DATE)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn write(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

/// A committed crate database with one advisory and one of each thing
/// the script leaves out; its HEAD commit.
fn crate_db(dir: &Path) -> String {
    git(dir.parent().unwrap(), &["init", "-q", dir.to_str().unwrap()]);
    let crates = dir.join("crates");
    let advisory = fs::read(data("crate-db/crates/shaky/RUSTSEC-0000-0001.md")).unwrap();
    write(&crates.join("shaky/RUSTSEC-0000-0001.md"), &advisory);
    write(&crates.join("shaky/notes.txt"), b"not an advisory\n");
    write(&crates.join("shaky/RUSTSEC-0000-0009.md"), &vec![b'x'; 1024 * 1024 + 1]);
    write(&crates.join(".hidden/RUSTSEC-0000-0008.md"), &advisory);
    std::os::unix::fs::symlink("RUSTSEC-0000-0001.md", crates.join("shaky/link.md")).unwrap();
    write(&dir.join(".gitignore"), b"*.tmp\n");
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", "advisories"]);
    git(dir, &["remote", "add", "origin", "https://example.invalid/crate-db.git"]);
    git(dir, &["rev-parse", "HEAD"])
}

/// An archive with one record and one of each entry the script leaves out.
fn archive(path: &Path) {
    let record = fs::read_to_string(data("open-db/npm/TEST-0001.json")).unwrap();
    let entries = json!([
        ["TEST-0001.json", record],
        ["readme.txt", "not a record"],
        ["../escape.json", "{}"],
        ["sub/TEST-0002.json", "{}"],
        ["broken.json", "{ not json"],
        ["big.json", format!("[{}0]", "0,".repeat(600 * 1024))],
    ]);
    let script = "import json, sys, zipfile\n\
                  with zipfile.ZipFile(sys.argv[1], 'w', zipfile.ZIP_DEFLATED) as z:\n\
                  \x20   z.writestr('dir/', '')\n\
                  \x20   for name, text in json.load(sys.stdin):\n\
                  \x20       z.writestr(name, text)\n";
    let mut child = Command::new("python3")
        .args(["-I", "-c", script])
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), entries.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn snapshot(out: &Path, db: &Path, zip: &Path, extra: &[&str]) -> Output {
    Command::new("python3")
        .arg("-I")
        .arg(repo().join("xtask/advisories/snapshot.py"))
        .arg("--out")
        .arg(out)
        .arg("--crate-db")
        .arg(db)
        .arg(format!("--open-zip=npm={}", zip.display()))
        .args(["--now", NOW])
        .args(extra)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap()
}

fn setup() -> (tempfile::TempDir, PathBuf, PathBuf, String) {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("db");
    let commit = crate_db(&db);
    let zip = d.path().join("npm.zip");
    archive(&zip);
    (d, db, zip, commit)
}

#[test]
fn what_the_script_writes_loads_under_its_pin() {
    let (d, db, zip, commit) = setup();
    let out = d.path().join("advisory-snapshot");
    let run = snapshot(&out, &db, &zip, &[]);
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let pin = String::from_utf8(run.stdout).unwrap().trim().to_owned();

    let s = load(&out, Some(&pin)).unwrap();
    assert_eq!(s.sha256, pin);
    assert_eq!(s.crate_commit, commit);
    assert_eq!(s.crate_date, COMMIT_DATE);
    // The time the data was taken, from the clock, not the commit's.
    assert_eq!(s.created, NOW_TEXT);
    let ids = |e, name, version| -> Vec<String> {
        s.database.matching(e, name, version).iter().map(|a| a.id.clone()).collect()
    };
    assert_eq!(ids(Ecosystem::Crates, "shaky", "1.1.0"), ["RUSTSEC-0000-0001"]);
    assert_eq!(ids(Ecosystem::Npm, "padder", "1.9.9"), ["TEST-0001"]);
    assert_eq!(s.crate_files.len(), 1);

    let manifest: Value =
        serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
    let files: Vec<&String> = manifest["files"].as_object().unwrap().keys().collect();
    assert_eq!(files, ["crate-db/crates/shaky/RUSTSEC-0000-0001.md", "open-db/npm/TEST-0001.json"]);
    let skipped: Vec<(String, String)> = manifest["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["path"].as_str().unwrap().into(), e["why"].as_str().unwrap().into()))
        .collect();
    let want = [
        ("crates/.hidden", "not a plain directory"),
        ("crate-db/crates/shaky/RUSTSEC-0000-0009.md", "larger than 1 MiB"),
        ("crate-db/crates/shaky/link.md", "not a plain file"),
        ("open-db/npm/../escape.json", "not a plain file name"),
        ("open-db/npm/big.json", "larger than 1 MiB"),
        ("open-db/npm/broken.json", "not JSON"),
        ("open-db/npm/readme.txt", "not a plain file name"),
        ("open-db/npm/sub/TEST-0002.json", "not a plain file name"),
    ];
    let want: Vec<(String, String)> =
        want.iter().map(|(p, w)| ((*p).to_owned(), (*w).to_owned())).collect();
    assert_eq!(skipped, want);
    assert!(!out.join("escape.json").exists() && !d.path().join("escape.json").exists());
    let source = &manifest["sources"]["crate-db"];
    assert_eq!(source["url"], "https://example.invalid/crate-db.git");
    let npm = &manifest["sources"]["open-db"]["npm"];
    assert_eq!(
        npm["sha256"].as_str().unwrap(),
        isonomic_audit_supply::snapshot::sha256(&fs::read(&zip).unwrap())
    );
}

#[test]
fn a_checkout_that_is_not_its_commit_is_refused() {
    let (d, db, zip, _) = setup();
    let advisory = db.join("crates/shaky/RUSTSEC-0000-0001.md");
    let original = fs::read(&advisory).unwrap();
    let untracked = db.join("crates/shaky/RUSTSEC-0000-0007.md");
    let ignored = db.join("crates/shaky/x.tmp");
    for what in ["changed", "untracked", "ignored"] {
        match what {
            "changed" => fs::write(&advisory, b"```toml\n[advisory]\n```\n").unwrap(),
            "untracked" => write(&untracked, &original),
            _ => write(&ignored, b""),
        }
        let out = d.path().join(format!("out-{what}"));
        let run = snapshot(&out, &db, &zip, &[]);
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(!run.status.success(), "{what}: taken");
        assert!(stderr.contains("is not a clean checkout"), "{what}: {stderr}");
        assert!(!out.exists(), "{what}: left a snapshot");
        match what {
            "changed" => fs::write(&advisory, &original).unwrap(),
            "untracked" => fs::remove_file(&untracked).unwrap(),
            _ => fs::remove_file(&ignored).unwrap(),
        }
    }
    // Clean again, it is taken.
    assert!(snapshot(&d.path().join("out"), &db, &zip, &[]).status.success());
}

#[test]
fn bad_arguments_and_archives_leave_nothing() {
    let (d, db, zip, _) = setup();
    let out = d.path().join("out");
    // An ecosystem with no address in the notices.
    let other = format!("--open-zip=pypi={}", zip.display());
    let run = snapshot(&out, &db, &zip, &[&other]);
    assert!(String::from_utf8_lossy(&run.stderr).contains("no open-data source for pypi"));
    assert!(!run.status.success() && !out.exists());
    let run = snapshot(&out, &db, &zip, &["--open-zip", "npm"]);
    assert!(String::from_utf8_lossy(&run.stderr).contains("ECOSYSTEM=FILE"));
    assert!(!run.status.success() && !out.exists());
    // An archive that is not one stops the run, and the part written goes.
    let not_zip = d.path().join("not.zip");
    fs::write(&not_zip, b"not an archive").unwrap();
    let run = snapshot(&out, &db, &not_zip, &[]);
    assert!(!run.status.success() && !out.exists());
    // An existing directory is never written into.
    fs::create_dir_all(&out).unwrap();
    let run = snapshot(&out, &db, &zip, &[]);
    assert!(String::from_utf8_lossy(&run.stderr).contains("already exists"));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}
