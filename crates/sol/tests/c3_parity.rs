// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The C3 ports must report what C3 reports on its own test contracts
//! (`docs/sol-c3-gap.md`). `testdata-c3/cases.json`, written by
//! `xtask/c3/vendor.py`, lists each of C3's unit tests: the contracts it
//! loads and the instances (file and line) C3 reports in them. Each case is
//! linted as a scan lints it, with every lint of every severity on, and a
//! run that fails (an import that does not resolve, an error in the
//! analysis) falls back to the syntax-level lints; then the detector's own
//! instances are compared, under the port's own ID where the case names
//! one.

use std::path::PathBuf;

use isonomic_audit_sol::host::config::lint::Severity;
use isonomic_audit_sol::run::{Options, lint, lint_syntax};

mod c3_common;

use c3_common::instances;

#[test]
fn ports_report_what_c3_reports() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata-c3");
    let root = root.canonicalize().unwrap();
    let cases: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("cases.json")).unwrap()).unwrap();
    let cases = cases.as_array().unwrap();
    assert!(!cases.is_empty());

    let mut failures = Vec::new();
    for case in cases {
        // A port whose C3 ID is also a C2 lint's goes by its own `id`.
        let id = case.get("id").unwrap_or(&case["detector"]).as_str().unwrap();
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
        let mut options = Options::new(root.clone());
        options.severity = Some(vec![
            Severity::High,
            Severity::Med,
            Severity::Low,
            Severity::Info,
            Severity::Gas,
            Severity::CodeSize,
        ]);
        let mut output = lint(&files, &options);
        if output.error.is_some() {
            output = lint_syntax(&files, &options);
        }
        let got = instances(&output.json, &root, id);
        if got != want {
            failures.push(format!(
                "{id} on {files:?}: want {want:?}, got {got:?} ({:?})",
                output.error
            ));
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
