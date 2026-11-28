// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Every detector against a vulnerable and a remediated case (spec 5.10):
//! C8's own cases in `testdata/` where it has them, and ours in
//! `testdata/ours/` in the same form. A vulnerable case must trip its
//! detector and a remediated one must not.

use std::collections::BTreeSet;
use std::path::Path;

use isonomic_audit_rs::detectors::DETECTORS;
use isonomic_audit_rs::{manifest, source};

fn hits(detector: &str, case: &Path) -> Vec<u32> {
    let text = std::fs::read_to_string(case).unwrap();
    let all = match case.extension().and_then(|e| e.to_str()) {
        Some("toml") => manifest::overflow_check(&text).into_iter().collect(),
        _ => source::check(&text).unwrap_or_else(|e| panic!("{}: {e}", case.display())).hits,
    };
    all.into_iter().filter(|h| h.detector == detector).map(|h| h.line).collect()
}

#[test]
fn vulnerable_cases_trip_their_detector_and_remediated_ones_do_not() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
    let mut covered = BTreeSet::new();
    let mut kinds = BTreeSet::new();
    for dir in [testdata.clone(), testdata.join("ours")] {
        for detector in std::fs::read_dir(dir).unwrap().flatten() {
            let id = detector.file_name().into_string().unwrap();
            if id == "ours" || id == "known-vulnerabilities" {
                continue;
            }
            for case in std::fs::read_dir(detector.path()).unwrap().flatten() {
                let name = case.file_name().into_string().unwrap();
                let found = hits(&id, &case.path());
                if name.starts_with("vulnerable") {
                    assert!(!found.is_empty(), "{id}/{name} was not reported");
                    kinds.insert((id.clone(), true));
                } else {
                    assert!(found.is_empty(), "{id}/{name} was reported at {found:?}");
                    kinds.insert((id.clone(), false));
                }
                covered.insert(id.clone());
            }
        }
    }
    // The dependency detector's cases are in `tests/manifests.rs`.
    for d in DETECTORS.iter().filter(|d| d.id != "known-vulnerabilities") {
        assert!(kinds.contains(&(d.id.to_owned(), true)), "no vulnerable case for {}", d.id);
        assert!(kinds.contains(&(d.id.to_owned(), false)), "no remediated case for {}", d.id);
    }
    assert_eq!(covered.len(), DETECTORS.len() - 1);
}
