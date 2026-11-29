// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! SC labels in the outputs: a finding whose slug is one of C7's Solidity
//! slugs shows its label in the markdown report, the export labels and
//! SARIF (a rule tag and a result property); other slugs show none.

use std::fs;
use std::path::Path;

use isonomic_audit_core::Store;
use isonomic_audit_core::paths::DataRoot;
use isonomic_audit_report::export::{ExportFilters, collect, list_project_ids};
use isonomic_audit_report::report::report_markdown;
use isonomic_audit_report::sarif::to_sarif;
use serde_json::Value;

const USERS: &str = "alpha/files/src/api/users.ts.json";

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy(&e.path(), &t);
        } else {
            fs::copy(e.path(), t).unwrap();
        }
    }
}

/// The report fixture with the `sql-injection` finding's slug made
/// `sol-reentrancy` (SC05).
fn store() -> (tempfile::TempDir, Store) {
    let d = tempfile::tempdir().unwrap();
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/report-samples/input");
    let data = d.path().join("data");
    copy(&input, &data);
    let path = data.join(USERS);
    let text = fs::read_to_string(&path).unwrap();
    assert_eq!(text.matches("\"sql-injection\"").count(), 1);
    fs::write(&path, text.replace("\"sql-injection\"", "\"sol-reentrancy\"")).unwrap();
    let s = Store::new(DataRoot::new(data));
    (d, s)
}

#[test]
fn markdown_report_shows_the_label() {
    let (_d, s) = store();
    let all = s.load_all_file_records("alpha").unwrap();
    let records: Vec<_> = all.iter().collect();
    let md = report_markdown(&records, "alpha", "2026-11-10T12:00:00.000Z");
    assert!(md.contains("- **Slug:** sol-reentrancy\n- **SC label:** SC05\n"), "{md}");
    assert_eq!(md.matches("- **SC label:**").count(), 1, "other slugs carry none");
}

#[test]
fn export_and_sarif_carry_the_label() {
    let (_d, s) = store();
    let out = collect(&s, &list_project_ids(&s), &ExportFilters::default());
    let sol = out.findings.iter().find(|f| f.finding.vuln_slug == "sol-reentrancy").unwrap();
    assert!(sol.labels.contains(&"sc:SC05".to_owned()), "{:?}", sol.labels);
    for f in out.findings.iter().filter(|f| f.finding.vuln_slug != "sol-reentrancy") {
        assert!(!f.labels.iter().any(|l| l.starts_with("sc:")), "{:?}", f.labels);
    }

    let v: Value = to_sarif(&out.findings, "0.1.0");
    let run = &v["runs"][0];
    for rule in run["tool"]["driver"]["rules"].as_array().unwrap() {
        let tags = rule["properties"]["tags"].as_array().unwrap();
        if rule["id"] == "sol-reentrancy" {
            assert_eq!(tags, &vec![Value::from("security"), Value::from("SC05")]);
        } else {
            assert_eq!(tags, &vec![Value::from("security")], "{}", rule["id"]);
        }
    }
    for r in run["results"].as_array().unwrap() {
        let label = &r["properties"]["scLabel"];
        if r["ruleId"] == "sol-reentrancy" {
            assert_eq!(label, "SC05");
        } else {
            assert!(label.is_null(), "{}", r["ruleId"]);
        }
    }
}
