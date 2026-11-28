// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Rust analysis from the command line (spec 5.10): in a project that
//! touches a chain, C8's detectors land in the records as candidates, and
//! a file that ends its run costs only itself.

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;

fn bin(cwd: &Path) -> Command {
    let mut c = Command::cargo_bin("isonomic-audit").unwrap();
    c.current_dir(cwd)
        .env_remove("ISONOMIC_AUDIT_DATA_ROOT")
        .env_remove("ISONOMIC_AUDIT_ADVISORY_DB")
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

const SIGNER: &str = "pub fn sign(key: Option<[u8; 32]>) -> [u8; 32] {\n    key.unwrap()\n}\n";

fn make_repo(dependency: &str) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("id");
    let manifest = format!("[package]\nname = \"id\"\n\n[dependencies]\n{dependency} = \"1\"\n");
    write(&repo, "Cargo.toml", &manifest);
    write(&repo, "src/lib.rs", SIGNER);
    (d, repo)
}

fn slugs(repo: &Path, rel: &str) -> Vec<String> {
    let path = repo.join(".isonomic-audit/data/id/files").join(format!("{rel}.json"));
    let Ok(text) = fs::read_to_string(path) else { return Vec::new() };
    let record: serde_json::Value = serde_json::from_str(&text).unwrap();
    let candidates = record["candidates"].as_array().cloned().unwrap_or_default();
    candidates.iter().filter_map(|c| c["vulnSlug"].as_str().map(str::to_owned)).collect()
}

#[test]
fn a_chain_project_gets_the_rust_detectors() {
    let (_d, repo) = make_repo("alloy");
    let (code, s) = run(bin(&repo).args(["scan", "--project-id", "id", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert!(slugs(&repo, "src/lib.rs").contains(&"rs-unsafe-unwrap".to_owned()), "{s}");
    assert!(slugs(&repo, "Cargo.toml").contains(&"rs-overflow-check".to_owned()), "{s}");
}

#[test]
fn other_rust_projects_do_not() {
    let (_d, repo) = make_repo("serde");
    let (code, s) = run(bin(&repo).args(["scan", "--project-id", "id", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert!(slugs(&repo, "src/lib.rs").iter().all(|slug| !slug.starts_with("rs-")), "{s}");
}

#[test]
fn a_file_that_ends_its_run_costs_only_itself() {
    let (_d, repo) = make_repo("alloy");
    // Nested deeply enough to end the process that parses it.
    let deep = format!("pub fn f() -> u8 {{ {}1{} }}\n", "(".repeat(200_000), ")".repeat(200_000));
    write(&repo, "src/deep.rs", &deep);
    // Read before it in the same run, and after it in the next.
    write(&repo, "src/before.rs", SIGNER);
    let (code, s) = run(bin(&repo).args(["scan", "--project-id", "id", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("1 Rust file(s) could not be read or parsed"), "{s}");
    assert!(s.ends_with("src/deep.rs\n") || s.contains("src/deep.rs"), "{s}");
    assert!(slugs(&repo, "src/lib.rs").contains(&"rs-unsafe-unwrap".to_owned()), "{s}");
    assert_eq!(slugs(&repo, "src/before.rs"), ["rs-unsafe-unwrap"], "{s}");
}
