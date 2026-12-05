// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Supply-chain analysis from the command line (spec 5.10): lockfiles and
//! contract libraries land in the records as candidates, with advisory
//! data from the operator's directories and nothing fetched.

use std::fs;
use std::path::Path;

use assert_cmd::Command;

fn bin(cwd: &Path) -> Command {
    let mut c = Command::cargo_bin("isonomic-audit").unwrap();
    c.current_dir(cwd)
        .env_remove("ISONOMIC_AUDIT_DATA_ROOT")
        .env_remove("ISONOMIC_AUDIT_ADVISORY_DB")
        .env_remove("ISONOMIC_AUDIT_SUPPLY_DB")
        .env_remove("ISONOMIC_AUDIT_ADVISORY_SNAPSHOT")
        .env("NO_COLOR", "1");
    c
}

fn run(c: &mut Command) -> (i32, String) {
    let o = c.output().unwrap();
    let s = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    (o.status.code().unwrap_or(-1), s)
}

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn slugs(repo: &Path, rel: &str) -> Vec<String> {
    let path = repo.join(".isonomic-audit/data/app/files").join(format!("{rel}.json"));
    let Ok(text) = fs::read_to_string(path) else { return Vec::new() };
    let record: serde_json::Value = serde_json::from_str(&text).unwrap();
    let candidates = record["candidates"].as_array().cloned().unwrap_or_default();
    candidates.iter().filter_map(|c| c["vulnSlug"].as_str().map(str::to_owned)).collect()
}

const LOCK: &str = r#"{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/padder": {
      "version": "1.0.0",
      "hasInstallScript": true
    }
  }
}
"#;

const ADVISORY: &str = r#"{
  "id": "TEST-0001",
  "summary": "padder runs code from its input",
  "affected": [{
    "package": { "ecosystem": "npm", "name": "padder" },
    "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }] }]
  }]
}
"#;

#[test]
fn lockfiles_and_libraries_get_supply_chain_candidates() {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("app");
    write(&repo, "web/package-lock.json", LOCK);
    write(&repo, ".gitmodules", "[submodule \"lib/sig\"]\n\tpath = lib/sig\n\turl = x\n");
    write(&repo, "lib/sig/contracts/package.json", r#"{"name": "padder", "version": "1.5.0"}"#);
    write(&repo, "lib/sig/src/A.sol", "contract A {}\n");
    let db = d.path().join("advisories");
    write(&db, "TEST-0001.json", ADVISORY);
    let (code, s) = run(bin(&repo).env("ISONOMIC_AUDIT_SUPPLY_DB", &db).args([
        "scan",
        "--project-id",
        "app",
        "--root",
        ".",
        "--matchers",
        "supply",
    ]));
    assert_eq!(code, 0, "{s}");
    assert_eq!(
        slugs(&repo, "web/package-lock.json"),
        ["supply-known-vulnerability", "supply-install-script"],
        "{s}"
    );
    assert_eq!(slugs(&repo, ".gitmodules"), ["supply-known-vulnerability"], "{s}");
}

#[test]
fn the_gate_runs_it_wherever_there_is_a_lockfile() {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("app");
    write(&repo, "nested/package-lock.json", LOCK);
    let (code, s) = run(bin(&repo).args(["scan", "--project-id", "app", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert_eq!(slugs(&repo, "nested/package-lock.json"), ["supply-install-script"], "{s}");
    assert!(s.contains("checked against the shipped advisory data only"), "{s}");
}

#[test]
fn a_project_with_only_unread_lockfiles_is_told_so() {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("app");
    write(&repo, "web/yarn.lock", "# yarn lockfile v1\n");
    write(&repo, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
    let (code, s) = run(bin(&repo).args(["scan", "--project-id", "app", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert!(
        s.contains(
            "2 lockfile(s) of a form this analyzer does not read: pnpm-lock.yaml, web/yarn.lock"
        ),
        "{s}"
    );
}

#[test]
fn a_database_variable_that_names_no_directory_is_reported_as_set() {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("app");
    write(&repo, "package-lock.json", LOCK);
    let (code, s) = run(bin(&repo)
        .env("ISONOMIC_AUDIT_SUPPLY_DB", d.path().join("missing"))
        .args(["scan", "--project-id", "app", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("(ISONOMIC_AUDIT_SUPPLY_DB is set, but not to a directory)"), "{s}");
}

/// A snapshot holding [`ADVISORY`], in `dir`.
fn snapshot(dir: &Path) {
    use isonomic_audit_supply::snapshot::sha256;
    write(dir, "open-db/npm/TEST-0001.json", ADVISORY);
    let manifest = serde_json::json!({
        "format": 1,
        "created": "2026-12-05T00:00:00Z",
        "sources": { "crate-db": { "commit": "abc", "date": "2026-12-04" } },
        "files": { "open-db/npm/TEST-0001.json": sha256(ADVISORY.as_bytes()) }
    });
    write(dir, "manifest.json", &manifest.to_string());
}

#[test]
fn the_snapshot_is_read_in_place_of_the_database_directories() {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("app");
    write(&repo, "package-lock.json", LOCK);
    let snap = d.path().join("snap");
    snapshot(&snap);
    let empty = d.path().join("empty");
    fs::create_dir_all(&empty).unwrap();
    let (code, s) = run(bin(&repo)
        .env("ISONOMIC_AUDIT_ADVISORY_SNAPSHOT", &snap)
        .env("ISONOMIC_AUDIT_SUPPLY_DB", &empty)
        .args(["scan", "--project-id", "app", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert_eq!(
        slugs(&repo, "package-lock.json"),
        ["supply-known-vulnerability", "supply-install-script"],
        "{s}"
    );
    assert!(s.contains("packages were checked against the advisory snapshot"), "{s}");
}

#[test]
fn a_missing_or_tampered_snapshot_stops_the_scan() {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("app");
    write(&repo, "package-lock.json", LOCK);
    let snap = d.path().join("snap");
    let scan = |s: &mut Command| {
        run(s.env("ISONOMIC_AUDIT_ADVISORY_SNAPSHOT", &snap).args([
            "scan",
            "--project-id",
            "app",
            "--root",
            ".",
        ]))
    };
    let (code, s) = scan(&mut bin(&repo));
    assert_ne!(code, 0, "{s}");
    assert!(s.contains("advisory snapshot rejected: no advisory snapshot at"), "{s}");
    snapshot(&snap);
    write(&snap, "open-db/npm/TEST-0001.json", "[]");
    let (code, s) = scan(&mut bin(&repo));
    assert_ne!(code, 0, "{s}");
    assert!(s.contains("does not match its SHA-256 in the manifest"), "{s}");
    assert!(!repo.join(".isonomic-audit/data/app/files/package-lock.json.json").exists());
}
