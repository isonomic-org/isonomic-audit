// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Milestone 0 gate: a data directory written by R1 is read and rewritten
//! unchanged (docs/parity.md).
//!
//! The fixtures come from `cargo xtask r1-data`. Set
//! `ISONOMIC_AUDIT_R1_DATA` to the `--full` output to run the same checks
//! over every record of R1's own data directory.

use std::fs;
use std::path::{Path, PathBuf};

use isonomic_audit_core::Store;
use isonomic_audit_core::paths::DataRoot;
use serde_json::Value;

fn fixtures() -> PathBuf {
    match std::env::var("ISONOMIC_AUDIT_R1_DATA") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/r1-data"),
    }
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap().flatten() {
        let dst = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &dst);
        } else {
            fs::copy(entry.path(), dst).unwrap();
        }
    }
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap().flatten() {
        if entry.path().is_dir() {
            files(&entry.path(), out);
        } else {
            out.push(entry.path());
        }
    }
}

fn project_of(data: &Path) -> String {
    let mut ids: Vec<String> = fs::read_dir(data)
        .unwrap()
        .flatten()
        .filter(|e| e.path().join("files").is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(ids.len(), 1, "one project per fixture");
    ids.remove(0)
}

/// Copies a stage, has this crate read and write every record, and
/// returns (input dir, output dir, record count).
fn rewrite(stage: &str) -> (tempfile::TempDir, PathBuf, usize) {
    let src = fixtures().join(stage).join("data");
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    copy_tree(&src, &data);
    let project = project_of(&data);
    let store = Store::new(DataRoot::new(&data));
    let records = store.load_all_file_records(&project).unwrap();
    assert!(store.take_warnings().is_empty(), "R1 data reads without warnings");
    for r in &records {
        store.write_file_record(r).unwrap();
    }
    (tmp, src, records.len())
}

fn relative_files(root: &Path) -> Vec<PathBuf> {
    let mut all = Vec::new();
    files(root, &mut all);
    let mut rel: Vec<PathBuf> =
        all.into_iter().map(|p| p.strip_prefix(root).unwrap().to_owned()).collect();
    rel.sort();
    rel
}

#[test]
fn r1_fixed_point_is_rewritten_byte_for_byte() {
    let (tmp, src, count) = rewrite("fixed");
    assert!(count > 0);
    let out = tmp.path().join("data");
    assert_eq!(relative_files(&src), relative_files(&out));
    for rel in relative_files(&src) {
        let a = fs::read_to_string(src.join(&rel)).unwrap();
        let b = fs::read_to_string(out.join(&rel)).unwrap();
        assert_eq!(a, b, "{} changed on rewrite", rel.display());
    }
}

/// R1 moves a backfilled ID to the end of its finding, then to the front on
/// the next pass; both layouts are R1's. True when the input differs from
/// R1's rewrite only in where keys sit.
fn input_is_r1_layout(input: &str, theirs: &str) -> bool {
    let mut a: Vec<&str> = input.lines().map(|l| l.trim().trim_end_matches(',')).collect();
    let mut b: Vec<&str> = theirs
        .lines()
        .map(|l| l.trim().trim_end_matches(','))
        .filter(|l| !l.starts_with("\"findingId\""))
        .collect();
    a.sort_unstable();
    b.sort_unstable();
    a == b
}

#[test]
fn raw_r1_records_keep_their_bytes_and_gain_r1s_ids() {
    let (tmp, raw, _) = rewrite("raw");
    let out = tmp.path().join("data");
    let r1_rewritten = fixtures().join("rewritten").join("data");
    for rel in relative_files(&raw) {
        let input = fs::read_to_string(raw.join(&rel)).unwrap();
        let ours = fs::read_to_string(out.join(&rel)).unwrap();
        let theirs = fs::read_to_string(r1_rewritten.join(&rel)).unwrap();
        // Same content as R1's own rewrite, finding IDs included.
        let ours_v: Value = serde_json::from_str(&ours).unwrap();
        let theirs_v: Value = serde_json::from_str(&theirs).unwrap();
        assert_eq!(ours_v, theirs_v, "{} differs from R1's rewrite", rel.display());
        // Where R1's rewrite keeps the bytes, so does ours; where R1 only
        // adds finding IDs, ours differs from the input by those lines only.
        // (A file R1 did not write itself, say one edited by hand, is held
        // to the content check above only.)
        let strip = |s: &str| {
            s.lines()
                .filter(|l| !l.trim_start().starts_with("\"findingId\""))
                .collect::<Vec<_>>()
                .join("\n")
        };
        if input == theirs {
            assert_eq!(input, ours, "{} changed on rewrite", rel.display());
        } else if strip(&input) == strip(&theirs) || input_is_r1_layout(&input, &theirs) {
            assert_eq!(strip(&input), strip(&ours), "{} changed beyond finding IDs", rel.display());
        }
    }
}

#[test]
fn a_second_rewrite_changes_nothing() {
    let (tmp, _, _) = rewrite("raw");
    let data = tmp.path().join("data");
    let before: Vec<String> =
        relative_files(&data).iter().map(|r| fs::read_to_string(data.join(r)).unwrap()).collect();
    let project = project_of(&data);
    let store = Store::new(DataRoot::new(&data));
    for r in store.load_all_file_records(&project).unwrap() {
        store.write_file_record(&r).unwrap();
    }
    let after: Vec<String> =
        relative_files(&data).iter().map(|r| fs::read_to_string(data.join(r)).unwrap()).collect();
    assert_eq!(before, after);
}
