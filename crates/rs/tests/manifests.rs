// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The detectors that read Cargo's files.

use std::path::{Path, PathBuf};

use isonomic_audit_rs::manifest::{advisories, known_vulnerabilities, overflow_check};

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
    let hits = known_vulnerabilities(&lock, &database);
    assert_eq!(hits.len(), 1);
    assert_eq!((hits[0].detector.as_str(), hits[0].line), ("known-vulnerabilities", 10));
    assert_eq!(
        hits[0].message,
        "Known vulnerability in shaky version 1.1.0. Advisory: RUSTSEC-0000-0001. . \
         https://example.org/shaky"
    );
    let lock = std::fs::read_to_string(case("remediated-1.lock")).unwrap();
    assert!(known_vulnerabilities(&lock, &database).is_empty());
}

#[test]
fn versions_outside_the_affected_range_and_other_sources_are_left_alone() {
    let database = advisories(&case("db"));
    let lock = |version: &str, source: &str| {
        format!("[[package]]\nname = \"shaky\"\nversion = \"{version}\"\n{source}")
    };
    let registry = "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    let count = |text: String| known_vulnerabilities(&text, &database).len();
    assert_eq!(count(lock("1.0.0", registry)), 1);
    assert_eq!(count(lock("0.9.9", registry)), 0);
    assert_eq!(count(lock("2.0.0", registry)), 0);
    // A path or git package of the same name is not the registry's.
    assert_eq!(count(lock("1.1.0", "")), 0);
    assert_eq!(count(lock("1.1.0", "source = \"git+https://example.org/shaky\"\n")), 0);
    assert!(advisories(Path::new("/nonexistent")).is_empty());
}
