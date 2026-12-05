// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The advisory snapshot: one that passes its checks is read, and one that
//! is missing, tampered with or not the pinned one is rejected.

use std::fs;
use std::path::{Path, PathBuf};

use isonomic_audit_core::registry::ProjectAnalyzer;
use isonomic_audit_supply::advisory::{Database, Ecosystem};
use isonomic_audit_supply::analyzer::SupplyAnalyzer;
use isonomic_audit_supply::snapshot::{SNAPSHOT_DIR, SnapshotError, load, resolve, sha256};
use serde_json::{Value, json};

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata").join(name)
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            copy_tree(&path, &to.join(entry.file_name()));
        } else {
            fs::copy(&path, to.join(entry.file_name())).unwrap();
        }
    }
}

fn listing(dir: &Path, rel: &str, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<_> = fs::read_dir(dir).unwrap().flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = format!("{rel}{}", entry.file_name().to_str().unwrap());
        if entry.path().is_dir() {
            listing(&entry.path(), &format!("{name}/"), out);
        } else {
            out.push((name, sha256(&fs::read(entry.path()).unwrap())));
        }
    }
}

/// Writes `manifest` with every file under the snapshot listed, and
/// returns its SHA-256.
fn write_manifest(dir: &Path, mut manifest: Value) -> String {
    let mut files = Vec::new();
    for sub in ["crate-db", "open-db"] {
        listing(&dir.join(sub), &format!("{sub}/"), &mut files);
    }
    let files: serde_json::Map<String, Value> =
        files.into_iter().map(|(name, hash)| (name, Value::String(hash))).collect();
    manifest["files"] = Value::Object(files);
    let bytes = serde_json::to_vec_pretty(&manifest).unwrap();
    fs::write(dir.join("manifest.json"), &bytes).unwrap();
    sha256(&bytes)
}

fn manifest() -> Value {
    json!({
        "format": 1,
        "created": "2026-12-05T00:00:00Z",
        "sources": {
            "crate-db": { "commit": "0123456789abcdef0123456789abcdef01234567", "date": "2026-12-04T10:00:00Z" },
            "open-db": { "npm": { "sha256": "00", "date": "Fri, 04 Dec 2026 10:00:00 GMT" } }
        }
    })
}

/// A snapshot of the test databases, in `parent/advisory-snapshot`.
fn snapshot(parent: &Path) -> (PathBuf, String) {
    let dir = parent.join(SNAPSHOT_DIR);
    copy_tree(&data("crate-db"), &dir.join("crate-db"));
    copy_tree(&data("open-db"), &dir.join("open-db"));
    let hash = write_manifest(&dir, manifest());
    (dir, hash)
}

fn ids(db: &Database, ecosystem: Ecosystem, name: &str, version: &str) -> Vec<String> {
    db.matching(ecosystem, name, version).iter().map(|a| a.id.clone()).collect()
}

#[test]
fn a_sound_snapshot_is_read_with_its_sources() {
    let d = tempfile::tempdir().unwrap();
    let (dir, hash) = snapshot(d.path());
    let s = load(&dir, Some(&hash)).unwrap();
    assert_eq!(s.sha256, hash);
    assert_eq!(s.crate_commit, "0123456789abcdef0123456789abcdef01234567");
    assert_eq!(s.crate_date, "2026-12-04T10:00:00Z");
    // The crate database's checked texts are kept for the Rust analyzer.
    assert_eq!(s.crate_files.len(), 4);
    assert!(s.crate_files.iter().any(|t| t.contains("RUSTSEC-0000-0001")));
    // Both forms are read, with the same rules as their directories.
    assert_eq!(ids(&s.database, Ecosystem::Crates, "shaky", "1.1.0"), ["RUSTSEC-0000-0001"]);
    assert!(ids(&s.database, Ecosystem::Crates, "gone", "1.0.0").is_empty(), "withdrawn");
    assert_eq!(ids(&s.database, Ecosystem::Npm, "padder", "1.9.9"), ["TEST-0001"]);
    assert_eq!(
        s.describe(),
        format!(
            "advisory snapshot {} taken 2026-12-05T00:00:00Z (crate database at 0123456789ab of \
             2026-12-04T10:00:00Z)",
            &hash[..12]
        )
    );
    // Unpinned, as in a development build, it is checked all the same.
    assert!(load(&dir, None).is_ok());
}

#[test]
fn a_missing_snapshot_is_rejected() {
    let d = tempfile::tempdir().unwrap();
    let nowhere = d.path().join("nowhere");
    assert_eq!(load(&nowhere, None).unwrap_err(), SnapshotError::Missing(nowhere.clone()));
    // A directory with no manifest is missing too.
    fs::create_dir_all(d.path().join("empty")).unwrap();
    assert!(matches!(load(&d.path().join("empty"), None), Err(SnapshotError::Missing(_))));
    // A release build must have one: beside the executable or named.
    assert!(matches!(resolve(None, Some(d.path()), Some("ab")), Err(SnapshotError::Missing(_))));
    assert!(matches!(resolve(None, None, Some("ab")), Err(SnapshotError::Missing(_))));
    assert!(matches!(resolve(Some(nowhere), None, None), Err(SnapshotError::Missing(_))));
    // A development build without one reads the operator's directories.
    assert!(resolve(None, Some(d.path()), None).unwrap().is_none());
    assert!(resolve(None, None, None).unwrap().is_none());
}

#[test]
fn the_snapshot_beside_the_executable_or_named_is_used() {
    let d = tempfile::tempdir().unwrap();
    let (dir, hash) = snapshot(d.path());
    let beside = resolve(None, Some(d.path()), Some(&hash)).unwrap().unwrap();
    assert_eq!(beside.dir, dir);
    let e = tempfile::tempdir().unwrap();
    let named = resolve(Some(dir.clone()), Some(e.path()), Some(&hash)).unwrap().unwrap();
    assert_eq!(named.sha256, hash);
}

#[test]
fn a_snapshot_other_than_the_pinned_one_is_rejected() {
    let d = tempfile::tempdir().unwrap();
    let (dir, hash) = snapshot(d.path());
    let other = "f".repeat(64);
    assert_eq!(
        load(&dir, Some(&other)).unwrap_err(),
        SnapshotError::Pin { expected: other, found: hash.clone() }
    );
    // A manifest rewritten to match changed files is not the pinned one.
    fs::write(dir.join("open-db/npm/TEST-0001.json"), "[]").unwrap();
    write_manifest(&dir, manifest());
    assert!(matches!(load(&dir, Some(&hash)), Err(SnapshotError::Pin { .. })));
}

#[test]
fn a_changed_file_is_rejected() {
    let d = tempfile::tempdir().unwrap();
    let (dir, _) = snapshot(d.path());
    fs::write(dir.join("open-db/npm/TEST-0001.json"), "[]").unwrap();
    let err = load(&dir, None).unwrap_err();
    assert_eq!(
        err,
        SnapshotError::File {
            path: "open-db/npm/TEST-0001.json".into(),
            why: "does not match its SHA-256 in the manifest".into()
        }
    );
    assert_eq!(
        err.to_string(),
        "snapshot file open-db/npm/TEST-0001.json: does not match its SHA-256 in the manifest"
    );
}

#[test]
fn a_removed_file_is_rejected() {
    let d = tempfile::tempdir().unwrap();
    let (dir, _) = snapshot(d.path());
    fs::remove_file(dir.join("crate-db/crates/shaky/RUSTSEC-0000-0001.md")).unwrap();
    assert_eq!(
        load(&dir, None).unwrap_err(),
        SnapshotError::File {
            path: "crate-db/crates/shaky/RUSTSEC-0000-0001.md".into(),
            why: "is listed in the manifest but missing".into()
        }
    );
}

#[test]
fn an_added_file_is_rejected() {
    let d = tempfile::tempdir().unwrap();
    let (dir, _) = snapshot(d.path());
    fs::write(dir.join("open-db/npm/EXTRA.json"), "{}").unwrap();
    assert_eq!(
        load(&dir, None).unwrap_err(),
        SnapshotError::Unlisted("open-db/npm/EXTRA.json".into())
    );
}

#[cfg(unix)]
#[test]
fn a_link_in_the_snapshot_is_rejected() {
    let d = tempfile::tempdir().unwrap();
    let (dir, _) = snapshot(d.path());
    let target = dir.join("open-db/npm/TEST-0001.json");
    let moved = d.path().join("outside.json");
    fs::rename(&target, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &target).unwrap();
    assert!(matches!(load(&dir, None), Err(SnapshotError::File { .. })), "a file link");
    fs::remove_file(&target).unwrap();
    fs::rename(&moved, &target).unwrap();
    assert!(load(&dir, None).is_ok());
    // A linked directory is not walked into.
    let npm = dir.join("open-db/npm");
    fs::rename(&npm, d.path().join("npm")).unwrap();
    std::os::unix::fs::symlink(d.path().join("npm"), &npm).unwrap();
    assert!(matches!(load(&dir, None), Err(SnapshotError::File { .. })), "a directory link");
}

#[test]
fn a_manifest_that_is_not_one_is_rejected() {
    let d = tempfile::tempdir().unwrap();
    let (dir, _) = snapshot(d.path());
    let cases: [(&str, Value); 4] = [
        ("format", json!({ "format": 2, "sources": manifest()["sources"].clone() })),
        ("commit", json!({ "format": 1 })),
        ("escape", {
            let mut m = manifest();
            m["files"] = json!({ "open-db/../../x.json": "0".repeat(64) });
            m
        }),
        ("hash", {
            let mut m = manifest();
            m["files"] = json!({ "open-db/npm/TEST-0001.json": "not a hash" });
            m
        }),
    ];
    for (what, value) in cases {
        fs::write(dir.join("manifest.json"), serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(load(&dir, None).is_err(), "{what}");
    }
    fs::write(dir.join("manifest.json"), "not json").unwrap();
    assert!(matches!(load(&dir, None), Err(SnapshotError::Manifest(_))));
}

#[test]
fn the_analyzer_reads_the_snapshot_and_not_the_directories() {
    let d = tempfile::tempdir().unwrap();
    let (dir, hash) = snapshot(d.path());
    let s = load(&dir, Some(&hash)).unwrap();
    // An empty directory named as the operator's is not read in its place.
    let empty = tempfile::tempdir().unwrap();
    let a = SupplyAnalyzer::default()
        .with_shipped(Database::default())
        .with_crate_db(Some(empty.path().to_owned()))
        .with_open_db(Some(empty.path().to_owned()))
        .with_snapshot(&s);
    let project = tempfile::tempdir().unwrap();
    fs::write(
        project.path().join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"shaky\"\nversion = \"1.1.0\"\nsource = \
         \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    )
    .unwrap();
    let found = a.analyze(project.path(), &[PathBuf::from("Cargo.lock")]);
    assert!(found.iter().any(|(_, c)| c.matched_pattern.contains("RUSTSEC-0000-0001")));
    assert_eq!(a.notes(), [format!("packages were checked against the {}", s.describe())]);
}
