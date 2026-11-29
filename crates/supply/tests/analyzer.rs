// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The analyzer over a whole project: a vulnerable and a remediated case
//! for each rule, and what it leaves out.

use std::fs;
use std::path::{Path, PathBuf};

use isonomic_audit_core::registry::{NoiseTier, ProjectAnalyzer};
use isonomic_audit_supply::advisory::Database;
use isonomic_audit_supply::analyzer::SupplyAnalyzer;

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata").join(name)
}

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn analyzer() -> SupplyAnalyzer {
    SupplyAnalyzer::default()
        .with_shipped(Database::default())
        .with_crate_db(Some(data("crate-db")))
        .with_open_db(Some(data("open-db")))
}

/// Every file under `root`, relative, as the scan lists them.
fn files(root: &Path) -> Vec<PathBuf> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.push(path.strip_prefix(root).unwrap().to_owned());
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// `path:line slug`, then the message, for each candidate.
fn run(a: &SupplyAnalyzer, root: &Path) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = a
        .analyze(root, &files(root))
        .into_iter()
        .map(|(p, c)| {
            (format!("{}:{} {}", p.display(), c.line_numbers[0], c.vuln_slug), c.matched_pattern)
        })
        .collect();
    found.sort();
    found
}

fn cargo(name: &str, version: &str) -> String {
    format!(
        "version = 4\n\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \
         \"registry+https://github.com/rust-lang/crates.io-index\"\n"
    )
}

fn npm(name: &str, version: &str, script: bool) -> String {
    let script = if script { ",\n      \"hasInstallScript\": true" } else { "" };
    format!(
        "{{\n  \"lockfileVersion\": 3,\n  \"packages\": {{\n    \"node_modules/{name}\": {{\n      \
         \"version\": \"{version}\"{script}\n    }}\n  }}\n}}\n"
    )
}

#[test]
fn cargo_lock_vulnerable_and_remediated() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "Cargo.lock", &cargo("shaky", "1.0.5"));
    let found = run(&analyzer(), d.path());
    let slugs: Vec<&str> = found.iter().map(|(s, _)| s.as_str()).collect();
    // Two advisories cover it, one from each form of the data.
    assert_eq!(
        slugs,
        ["Cargo.lock:4 supply-known-vulnerability", "Cargo.lock:4 supply-known-vulnerability"]
    );
    assert!(found.iter().any(|(_, m)| m
        == "Known vulnerability in shaky 1.0.5 (crates.io). Advisory: RUSTSEC-0000-0001. Shaky \
            parses past the end of its buffer. https://example.org/shaky"));
    write(d.path(), "Cargo.lock", &cargo("shaky", "1.2.0"));
    assert!(run(&analyzer(), d.path()).is_empty());
}

#[test]
fn abandoned_upstreams_vulnerable_and_remediated() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "Cargo.lock", &cargo("stale", "0.3.0"));
    write(d.path(), "web/package-lock.json", &npm("oldpkg", "1.0.0", false));
    let found = run(&analyzer(), d.path());
    let slugs: Vec<&str> = found.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(
        slugs,
        ["Cargo.lock:4 supply-unmaintained", "web/package-lock.json:4 supply-unmaintained"]
    );
    assert!(
        found[1].1.starts_with("Unmaintained upstream: oldpkg 1.0.0 (npm). Advisory: TEST-0003")
    );
    write(d.path(), "Cargo.lock", &cargo("fresh", "0.3.0"));
    write(d.path(), "web/package-lock.json", &npm("newpkg", "1.0.0", false));
    assert!(run(&analyzer(), d.path()).is_empty());
}

#[test]
fn install_scripts_vulnerable_and_remediated() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "package-lock.json", &npm("builder", "2.0.0", true));
    let found = run(&analyzer(), d.path());
    assert_eq!(
        found,
        [(
            "package-lock.json:4 supply-install-script".to_owned(),
            "builder 2.0.0 runs a script when it is installed".to_owned()
        )]
    );
    write(d.path(), "package-lock.json", &npm("builder", "2.0.0", false));
    assert!(run(&analyzer(), d.path()).is_empty());
}

#[test]
fn npm_vulnerable_and_remediated() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "npm-shrinkwrap.json", &npm("padder", "1.4.0", false));
    let found = run(&analyzer(), d.path());
    let slugs: Vec<&str> = found.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(slugs, ["npm-shrinkwrap.json:4 supply-known-vulnerability"]);
    write(d.path(), "npm-shrinkwrap.json", &npm("padder", "2.0.0", false));
    assert!(run(&analyzer(), d.path()).is_empty());
}

const GITMODULES: &str = "[submodule \"lib/sig\"]\n\tpath = lib/sig\n\turl = \
                          https://example.org/sig\n[submodule \"lib/plain\"]\n\tpath = \
                          lib/plain\n\turl = https://example.org/plain\n";

#[test]
fn contract_libraries_vulnerable_and_remediated() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), ".gitmodules", GITMODULES);
    write(d.path(), "foundry.lock", r#"{"lib/sig": {"tag": {"name": "v4.7.0", "rev": "abcd"}}}"#);
    // The library's root package and its contracts package, as checked out.
    write(d.path(), "lib/sig/package.json", r#"{"name": "sig-repo", "version": "4.7.0"}"#);
    write(
        d.path(),
        "lib/sig/contracts/package.json",
        r#"{"name": "@lib/contracts", "version": "4.7.0"}"#,
    );
    // The library's own lockfile is not what this project installs.
    write(d.path(), "lib/sig/package-lock.json", &npm("padder", "1.0.0", true));
    let found = run(&analyzer(), d.path());
    assert_eq!(
        found,
        [(
            ".gitmodules:2 supply-known-vulnerability".to_owned(),
            "Contract library lib/sig (https://example.org/sig, tag v4.7.0): Known vulnerability in \
             @lib/contracts 4.7.0 (npm). Advisory: TEST-0002. Contracts library signature \
             check can be bypassed. N/A"
                .to_owned()
        )]
    );
    let a = analyzer();
    a.analyze(d.path(), &files(d.path()));
    assert_eq!(
        a.notes(),
        ["1 contract librar(ies) with no package name and version in their checkout, not \
          checked against advisories: lib/plain"]
    );
    write(
        d.path(),
        "lib/sig/contracts/package.json",
        r#"{"name": "@lib/contracts", "version": "4.9.0"}"#,
    );
    assert!(run(&analyzer(), d.path()).is_empty());
}

#[test]
fn notes_say_what_was_not_read() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "Cargo.lock", "[[package]\n");
    write(d.path(), "app/yarn.lock", "# yarn lockfile v1\n");
    write(d.path(), "old/package-lock.json", "{\"lockfileVersion\": 1, \"dependencies\": {}}");
    let a = SupplyAnalyzer::default();
    assert!(a.analyze(d.path(), &files(d.path())).is_empty());
    assert_eq!(
        a.notes(),
        [
            "1 lockfile(s) could not be read or parsed: Cargo.lock",
            "1 lockfile(s) of a form this analyzer does not read: app/yarn.lock",
            "1 package-lock file(s) of lockfile version 1, which records no install scripts: \
             old/package-lock.json",
            "npm packages and contract libraries were checked against the shipped advisory data \
             only (ISONOMIC_AUDIT_SUPPLY_DB is not set)",
        ]
    );
    // A project with nothing to check says nothing.
    let e = tempfile::tempdir().unwrap();
    write(e.path(), "src/main.rs", "fn main() {}\n");
    assert!(a.analyze(e.path(), &files(e.path())).is_empty());
    assert!(a.notes().is_empty());
}

#[cfg(unix)]
#[test]
fn a_lockfile_that_leads_outside_the_project_is_not_read() {
    let outside = tempfile::tempdir().unwrap();
    write(outside.path(), "package-lock.json", &npm("padder", "1.0.0", true));
    let d = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("package-lock.json"),
        d.path().join("package-lock.json"),
    )
    .unwrap();
    let a = analyzer();
    assert!(a.analyze(d.path(), &[PathBuf::from("package-lock.json")]).is_empty());
    assert_eq!(a.notes()[0], "1 lockfile(s) could not be read or parsed: package-lock.json");
}

#[test]
fn a_lockfile_full_of_hits_is_cut_short() {
    let d = tempfile::tempdir().unwrap();
    let entries: Vec<String> = (0..300)
        .map(|i| format!("    \"node_modules/p{i}\": {{\n      \"version\": \"1.0.0\",\n      \"hasInstallScript\": true\n    }}"))
        .collect();
    let lock = format!(
        "{{\n  \"lockfileVersion\": 3,\n  \"packages\": {{\n{}\n  }}\n}}\n",
        entries.join(",\n")
    );
    write(d.path(), "package-lock.json", &lock);
    let a = analyzer();
    let found = a.analyze(d.path(), &files(d.path()));
    assert_eq!(found.len(), 200);
    assert_eq!(found[1].1.line_numbers[0], 8u32.into());
    assert!(
        a.notes()
            .contains(&"1 file(s) had more hits than are reported: package-lock.json".to_owned())
    );
}

#[test]
fn tiers() {
    let a = SupplyAnalyzer::default();
    assert_eq!(a.id(), "supply");
    assert_eq!(a.noise_tier("supply-known-vulnerability"), Some(NoiseTier::Precise));
    assert_eq!(a.noise_tier("supply-unmaintained"), Some(NoiseTier::Normal));
    assert_eq!(a.noise_tier("supply-install-script"), Some(NoiseTier::Noisy));
    assert_eq!(a.noise_tier("rs-unsafe-unwrap"), None);
    assert!(!a.fails_scan("supply-known-vulnerability"));
}

#[test]
fn unreadable_submodule_and_library_files_are_named() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), ".gitmodules", GITMODULES);
    write(d.path(), "foundry.lock", "{ not json");
    write(d.path(), "lib/sig/package.json", "{ not json");
    write(d.path(), "lib/plain/package.json", r#"{"private": true}"#);
    write(d.path(), "sub/.gitmodules", "x");
    let a = SupplyAnalyzer::default();
    let mut listed = files(d.path());
    // Listed, but gone by the time it is read.
    listed.push(PathBuf::from("gone/.gitmodules"));
    assert!(a.analyze(d.path(), &listed).is_empty());
    assert_eq!(
        a.notes(),
        [
            "3 submodule or library file(s) could not be read or parsed: foundry.lock, \
             gone/.gitmodules, lib/sig/package.json",
            "2 contract librar(ies) with no package name and version in their checkout, not \
             checked against advisories: lib/sig, lib/plain",
        ],
        "no library was checked, so nothing is said about the advisory data"
    );
}

#[test]
fn a_gitmodules_file_with_very_many_submodules_is_read_in_part() {
    let d = tempfile::tempdir().unwrap();
    let modules: String = (0..1_500)
        .map(|i| {
            format!("[submodule \"m{i}\"]\n\tpath = lib/m{i}\n\turl = https://example.org/m{i}\n")
        })
        .collect();
    write(d.path(), ".gitmodules", &modules);
    write(d.path(), "lib/m999/package.json", r#"{"name": "padder", "version": "1.0.0"}"#);
    write(d.path(), "lib/m1200/package.json", r#"{"name": "padder", "version": "1.0.0"}"#);
    let a = analyzer();
    let found: Vec<String> = a
        .analyze(d.path(), &files(d.path()))
        .into_iter()
        .map(|(p, c)| format!("{}:{}", p.display(), c.line_numbers[0]))
        .collect();
    assert_eq!(found, [".gitmodules:2999"]);
    assert_eq!(
        a.notes()[0],
        "1 submodule file(s) list more submodules than are checked; the first 1000 were: \
         .gitmodules"
    );
}

#[test]
fn an_unreadable_advisory_range_is_counted_in_the_notes() {
    let d = tempfile::tempdir().unwrap();
    let db = tempfile::tempdir().unwrap();
    write(
        db.path(),
        "a.json",
        r#"{"id": "TEST-0300", "affected": [{"package": {"ecosystem": "npm", "name": "p"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "x"}]}]}]}"#,
    );
    write(d.path(), "package-lock.json", &npm("p", "1.0.0", false));
    let a = analyzer().with_open_db(Some(db.path().to_owned()));
    assert!(a.analyze(d.path(), &files(d.path())).is_empty());
    assert_eq!(
        a.notes(),
        ["1 advisory range(s) had a version that could not be read and were left out"]
    );
}
