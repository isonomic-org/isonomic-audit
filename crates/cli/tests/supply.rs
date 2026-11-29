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
