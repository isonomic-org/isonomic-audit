// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The detectors that read Cargo's files.

use std::path::{Path, PathBuf};

use isonomic_audit_rs::manifest::{
    advisories, advisories_from, known_vulnerabilities, overflow_check,
};

fn case(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ours/known-vulnerabilities").join(name)
}

#[test]
fn overflow_checks_must_be_on_in_the_release_profile() {
    assert!(overflow_check("[profile.release]\noverflow-checks = true\n").is_none());
    let line = |text: &str| overflow_check(text).map(|h| h.line);
    assert_eq!(line("[package]\nname = \"a\"\n"), Some(1));
    assert_eq!(line("[package]\nname = \"a\"\n\n[profile.release]\nlto = true\n"), Some(4));
    assert_eq!(line("[profile.release]\noverflow-checks = false\n"), Some(1));
    assert_eq!(line("[profile.dev]\noverflow-checks = true\n"), Some(1));
    // Not a manifest at all: nothing to say.
    assert_eq!(line("not toml ["), None);
}

#[test]
fn a_locked_package_an_advisory_covers_is_reported() {
    let database = advisories(&case("db"));
    assert_eq!(
        database.keys().collect::<Vec<_>>(),
        ["shaky"],
        "the withdrawn one and the notice are left out"
    );
    let lock = std::fs::read_to_string(case("vulnerable-1.lock")).unwrap();
    let (hits, capped) = known_vulnerabilities(&lock, &database);
    assert!(!capped);
    assert_eq!(hits.len(), 1);
    assert_eq!((hits[0].detector.as_str(), hits[0].line), ("known-vulnerabilities", 10));
    assert_eq!(
        hits[0].message,
        "Known vulnerability in shaky version 1.1.0. Advisory: RUSTSEC-0000-0001. . \
         https://example.org/shaky"
    );
    let lock = std::fs::read_to_string(case("remediated-1.lock")).unwrap();
    assert!(known_vulnerabilities(&lock, &database).0.is_empty());
}

#[test]
fn versions_outside_the_affected_range_and_other_sources_are_left_alone() {
    let database = advisories(&case("db"));
    let lock = |version: &str, source: &str| {
        format!("[[package]]\nname = \"shaky\"\nversion = \"{version}\"\n{source}")
    };
    let registry = "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    let count = |text: String| known_vulnerabilities(&text, &database).0.len();
    assert_eq!(count(lock("1.0.0", registry)), 1);
    assert_eq!(count(lock("0.9.9", registry)), 0);
    assert_eq!(count(lock("2.0.0", registry)), 0);
    // A path or git package of the same name is not the registry's.
    assert_eq!(count(lock("1.1.0", "")), 0);
    assert_eq!(count(lock("1.1.0", "source = \"git+https://example.org/shaky\"\n")), 0);
    assert!(advisories(Path::new("/nonexistent")).is_empty());
}

#[test]
fn a_lock_of_nothing_but_vulnerable_packages_is_cut_short() {
    let database = advisories(&case("db"));
    let entry = |i: usize| {
        format!(
            "[[package]]\nname = \"shaky\"\nversion = \"1.0.{i}\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n"
        )
    };
    let lock: String = (0..300).map(entry).collect();
    let (hits, capped) = known_vulnerabilities(&lock, &database);
    assert!(capped);
    assert_eq!(hits.len(), 200);
    assert_eq!((hits[0].line, hits[1].line, hits[199].line), (2, 7, 997));
}

#[test]
fn a_package_says_what_it_builds_from_its_test_directories() {
    use isonomic_audit_rs::manifest::leaves_out;
    assert!(leaves_out("[package]\nname = \"a\"\n", "examples"));
    assert!(leaves_out("[package]\nname = \"a\"\n[lib]\npath = \"src/a.rs\"\n", "examples"));
    assert!(!leaves_out("", "examples"));
    assert!(!leaves_out("[workspace]\n", "examples"));
    let placed = "[package]\nname = \"a\"\n[[bin]]\nname = \"b\"\npath = \"examples/b.rs\"\n";
    assert!(!leaves_out(placed, "examples"));
    assert!(leaves_out(placed, "tests"));
    // A library at the top of the package has the directories beside it
    // as modules.
    assert!(!leaves_out("[package]\nname = \"a\"\n[lib]\npath = \"lib.rs\"\n", "tests"));
    assert!(!leaves_out("[package]\nname = \"a\"\n[lib]\npath = \"./lib.rs\"\n", "tests"));
}

#[test]
fn the_files_of_the_database_read_as_its_directory_does() {
    let mut texts = Vec::new();
    for name in ["dusty", "shaky", "steady"] {
        for file in std::fs::read_dir(case("db/crates").join(name)).unwrap().flatten() {
            texts.push(std::fs::read_to_string(file.path()).unwrap());
        }
    }
    // Not advisory files at all: left out, as in a directory.
    texts.push("no fence here".into());
    texts.push("```toml\nnot [ toml\n```".into());
    let from_files = advisories_from(&texts);
    let from_dir = advisories(&case("db"));
    let ids = |a: &isonomic_audit_rs::manifest::Advisories| -> Vec<(String, Vec<String>)> {
        a.iter().map(|(k, v)| (k.clone(), v.iter().map(|x| x.id.clone()).collect())).collect()
    };
    assert_eq!(ids(&from_files), ids(&from_dir));
    let lock = std::fs::read_to_string(case("vulnerable-1.lock")).unwrap();
    assert_eq!(known_vulnerabilities(&lock, &from_files).0.len(), 1);
}
