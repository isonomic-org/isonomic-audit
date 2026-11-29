// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: AGPL-3.0-only

//! The C4 ports must report what C4 reports on its own test contracts
//! (`docs/sol-c4-gap.md`). `testdata-c4/cases.json`, written by
//! `xtask/c4/vendor.py`, lists each of C4's detector tests: the contract
//! it reads and the instances (file and first line of the element C4
//! names first) of C4's committed snapshot for it.

use std::path::PathBuf;

mod common;

/// The contracts C1 rejects, since they redeclare a visible state variable
/// (`docs/sol-c4-gap.md`): only the syntax-level lints run on them.
const REJECTED: &[&str] = &[
    "shadowing-abstract/0.4.25/shadowing_abstract.sol",
    "shadowing-abstract/0.5.16/shadowing_abstract.sol",
];

#[test]
fn ports_report_what_c4_reports() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata-c4");
    let root = root.canonicalize().unwrap();
    let cases: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("cases.json")).unwrap()).unwrap();
    let cases = cases.as_array().unwrap();
    assert!(!cases.is_empty());

    let mut failures = Vec::new();
    for case in cases {
        let id = case["detector"].as_str().unwrap();
        let files: Vec<PathBuf> = case["contracts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| root.join(c.as_str().unwrap()))
            .collect();
        let mut want: Vec<(String, u64)> = case["expect"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e[0].as_str().unwrap().to_owned(), e[1].as_u64().unwrap()))
            .collect();
        want.sort();
        let run = common::run(&root, &files);
        let contract = case["contracts"][0].as_str().unwrap();
        if let Some(problem) = common::run_problem(&run, REJECTED.contains(&contract)) {
            failures.push(format!("{id} on {files:?}: {problem}"));
            continue;
        }
        let got = common::instances(&run.output.json, &root, id);
        if got != want {
            failures.push(format!("{id} on {files:?}: want {want:?}, got {got:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}
