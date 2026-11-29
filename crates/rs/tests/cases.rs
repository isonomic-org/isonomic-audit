// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Every detector against a vulnerable and a remediated case (spec 5.10):
//! C8's own cases in `testdata/` where it has them, and ours in
//! `testdata/ours/` in the same form. A vulnerable case must trip its
//! detector on the lines given here, and a remediated one must not trip it.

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

/// The first line of each hit on a vulnerable case, by detector and case.
const LINES: &[(&str, &str, &[u32])] = &[
    ("assert-violation", "vulnerable-1.rs", &[28]),
    ("avoid-panic-error", "vulnerable-1.rs", &[26]),
    ("avoid-unsafe-block", "vulnerable-1.rs", &[11]),
    ("divide-before-multiply", "vulnerable-1.rs", &[13]),
    ("divide-before-multiply", "vulnerable-2.rs", &[13]),
    ("divide-before-multiply", "vulnerable-3.rs", &[13]),
    ("empty-expect", "vulnerable-1.rs", &[11]),
    ("incorrect-exponentiation", "vulnerable-1.rs", &[29]),
    ("overflow-check", "vulnerable-1.toml", &[24]),
    ("unsafe-expect", "vulnerable-1.rs", &[36]),
    // A call over several lines is on the line its receiver starts.
    ("unsafe-expect", "vulnerable-2.rs", &[38, 42]),
    ("unsafe-expect", "vulnerable-3.rs", &[37]),
    ("unsafe-unwrap", "vulnerable-1.rs", &[21]),
    // Two calls on one line are one hit.
    ("unsafe-unwrap", "vulnerable-2.rs", &[21]),
    ("unsafe-unwrap", "vulnerable-3.rs", &[22]),
    ("unsafe-unwrap", "vulnerable-4.rs", &[24]),
];

#[test]
fn vulnerable_cases_trip_their_detector_and_remediated_ones_do_not() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
    let mut covered = BTreeSet::new();
    let mut kinds = BTreeSet::new();
    let mut checked = 0;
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
                    let lines = LINES.iter().find(|(d, c, _)| *d == id && *c == name);
                    let Some((_, _, lines)) = lines else { panic!("{id}/{name}: no lines given") };
                    assert_eq!(found, *lines, "{id}/{name}");
                    checked += 1;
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
    assert_eq!(checked, LINES.len(), "lines given for a case that is not there");
}
