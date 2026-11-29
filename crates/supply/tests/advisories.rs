// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Advisory data in both forms, and the versions each covers.

use std::path::{Path, PathBuf};

use isonomic_audit_supply::advisory::{Database, Ecosystem, Kind};
use isonomic_audit_supply::database::{SHIPPED, add_open, crate_db, open_db, shipped};

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata").join(name)
}

fn ids(db: &Database, ecosystem: Ecosystem, name: &str, version: &str) -> Vec<String> {
    db.matching(ecosystem, name, version).iter().map(|a| a.id.clone()).collect()
}

#[test]
fn the_crate_database_keeps_vulnerabilities_and_abandoned_crates() {
    let db = crate_db(&data("crate-db"));
    // The unsound notice and the withdrawn advisory are left out.
    assert_eq!(db.count(Ecosystem::Crates), 2);
    assert_eq!(ids(&db, Ecosystem::Crates, "shaky", "1.1.0"), ["RUSTSEC-0000-0001"]);
    assert!(ids(&db, Ecosystem::Crates, "shaky", "1.2.0").is_empty(), "patched");
    assert!(ids(&db, Ecosystem::Crates, "shaky", "0.9.0").is_empty(), "unaffected");
    assert!(ids(&db, Ecosystem::Crates, "gone", "1.0.0").is_empty(), "withdrawn");
    let stale = db.matching(Ecosystem::Crates, "stale", "0.1.0");
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0].kind, Kind::Unmaintained);
    // The same name in another registry is another package.
    assert!(ids(&db, Ecosystem::Npm, "shaky", "1.1.0").is_empty());
    assert_eq!(crate_db(Path::new("/nonexistent")).count(Ecosystem::Crates), 0);
}

#[test]
fn the_open_form_is_read_from_a_directory_tree() {
    let db = open_db(&data("open-db"));
    assert_eq!(ids(&db, Ecosystem::Npm, "padder", "1.9.9"), ["TEST-0001"]);
    assert!(ids(&db, Ecosystem::Npm, "padder", "2.0.0").is_empty(), "fixed");
    // Introduced at 4.0.0, last affected 4.8.0, and one version by name.
    let lib = |v: &str| ids(&db, Ecosystem::Npm, "@lib/contracts", v);
    assert!(lib("3.9.0").is_empty());
    assert_eq!(lib("4.0.0"), ["TEST-0002"]);
    assert_eq!(lib("4.8.0"), ["TEST-0002"]);
    assert!(lib("4.8.1").is_empty());
    assert_eq!(lib("3.4.0"), ["TEST-0002"]);
    let old = db.matching(Ecosystem::Npm, "oldpkg", "0.0.1");
    assert_eq!((old.len(), old[0].kind), (1, Kind::Unmaintained));
    assert_eq!(ids(&db, Ecosystem::Crates, "shaky", "1.0.5"), ["TEST-0006"]);
    assert!(ids(&db, Ecosystem::Crates, "shaky", "1.1.0").is_empty());
    let url = db.matching(Ecosystem::Npm, "padder", "1.0.0")[0].url.clone();
    assert_eq!(url.as_deref(), Some("https://example.org/padder"));
}

#[test]
fn ranges_are_read_in_version_order() {
    let mut db = Database::default();
    let doc = serde_json::json!({
        "id": "TEST-0100",
        "affected": [{
            "package": { "ecosystem": "npm", "name": "p" },
            "ranges": [{ "type": "SEMVER", "events": [
                { "fixed": "1.5.0" }, { "introduced": "3.0.0" },
                { "introduced": "1.0.0" }, { "fixed": "3.1.0-rc.1" }
            ] }]
        }, {
            "package": { "ecosystem": "npm", "name": "p" },
            "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "5.0.0" }] }]
        }]
    });
    add_open(&mut db, &doc);
    let hit = |v: &str| !ids(&db, Ecosystem::Npm, "p", v).is_empty();
    for (version, want) in [
        ("0.9.0", false),
        ("1.0.0", true),
        ("1.4.9", true),
        ("1.5.0", false),
        ("2.0.0", false),
        ("3.0.0", true),
        ("3.1.0-rc.0", true),
        ("3.1.0", false),
        ("5.0.0", true),
        ("not-a-version", false),
    ] {
        assert_eq!(hit(version), want, "{version}");
    }
    // Two ranges of one advisory that both cover a version are one hit.
    assert_eq!(ids(&db, Ecosystem::Npm, "p", "5.1.0"), ["TEST-0100"]);
}

#[test]
fn documents_that_say_nothing_usable_are_ignored() {
    let mut db = Database::default();
    for doc in [
        serde_json::json!({}),
        serde_json::json!({ "id": "X", "affected": "no" }),
        serde_json::json!({ "id": "X", "affected": [{ "package": { "ecosystem": "PyPI", "name": "a" } }] }),
        serde_json::json!({ "id": "X", "affected": [{ "package": { "name": "a" } }] }),
        serde_json::json!([1, "two", null]),
    ] {
        add_open(&mut db, &doc);
    }
    assert_eq!(db.count(Ecosystem::Npm) + db.count(Ecosystem::Crates), 0);
}

#[test]
fn the_shipped_data_is_a_valid_document() {
    let value: serde_json::Value = serde_json::from_str(SHIPPED).unwrap();
    assert!(value.is_array());
    let db = shipped();
    // Every shipped advisory names a package in a registry the analyzer reads.
    let all = value.as_array().unwrap();
    assert!(db.count(Ecosystem::Npm) + db.count(Ecosystem::Crates) >= all.len());
}

#[test]
fn short_versions_are_padded_and_unreadable_ranges_left_out_whole() {
    let mut db = Database::default();
    let doc = serde_json::json!([{
        "id": "TEST-0200",
        "affected": [{
            "package": { "ecosystem": "npm", "name": "p" },
            "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "1.0" }, { "fixed": "2" }] }]
        }]
    }, {
        "id": "TEST-0201",
        "affected": [{
            "package": { "ecosystem": "npm", "name": "q" },
            "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "2.x" }] }]
        }]
    }]);
    add_open(&mut db, &doc);
    let hit = |name: &str, v: &str| !ids(&db, Ecosystem::Npm, name, v).is_empty();
    assert!(!hit("p", "0.9.0"));
    assert!(hit("p", "1.0.0"));
    assert!(hit("p", "1.9.9"));
    assert!(!hit("p", "2.0.0"));
    // A fix that cannot be read must not leave the range open.
    assert!(!hit("q", "3.0.0"));
    assert!(!hit("q", "1.0.0"));
    assert_eq!(db.unread_ranges, 1);
}

#[test]
fn a_prerelease_after_the_patched_version_is_reported_by_the_crate_database() {
    // Cargo's requirement rules: `>= 1.2.0` does not take a prerelease,
    // so 1.3.0-alpha.1 counts as unpatched (docs/supply-chain.md).
    let db = crate_db(&data("crate-db"));
    assert_eq!(ids(&db, Ecosystem::Crates, "shaky", "1.3.0-alpha.1"), ["RUSTSEC-0000-0001"]);
    assert!(ids(&db, Ecosystem::Crates, "shaky", "1.3.0").is_empty());
}
