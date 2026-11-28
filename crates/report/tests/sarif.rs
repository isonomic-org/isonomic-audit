// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! SARIF 2.1.0 output over the report fixture: the shape code scanning
//! requires (checked property by property against the 2.1.0 schema's
//! required members and enums), rules per slug, levels, fingerprints.

use std::path::Path;

use isonomic_audit_core::Store;
use isonomic_audit_core::paths::DataRoot;
use isonomic_audit_report::export::{ExportFilters, collect, list_project_ids};
use isonomic_audit_report::sarif::{FINGERPRINT_KEY, to_sarif};
use serde_json::Value;

fn sarif() -> Value {
    let d = tempfile::tempdir().unwrap();
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/report-samples/input");
    let data = d.path().join("data");
    copy(&input, &data);
    let s = Store::new(DataRoot::new(data));
    let out = collect(&s, &list_project_ids(&s), &ExportFilters::default());
    to_sarif(&out.findings, "0.1.0")
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), t).unwrap();
        }
    }
}

#[test]
fn has_the_required_shape() {
    let v = sarif();
    assert_eq!(v["version"], "2.1.0");
    assert!(v["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
    let runs = v["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    let driver = &runs[0]["tool"]["driver"];
    assert_eq!(driver["name"], "Isonomic Audit");
    let rules = driver["rules"].as_array().unwrap();
    let results = runs[0]["results"].as_array().unwrap();
    // Unresolved findings only: users.ts CRITICAL + MEDIUM, exec.ts HIGH_BUG + HIGH, main.go HIGH.
    assert_eq!(results.len(), 5);
    for r in results {
        let rule = r["ruleId"].as_str().unwrap();
        let idx = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[idx]["id"], rule);
        assert!(["none", "note", "warning", "error"].contains(&r["level"].as_str().unwrap()));
        assert!(!r["message"]["text"].as_str().unwrap().is_empty());
        let loc = &r["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uriBaseId"], "%SRCROOT%");
        let start = loc["region"]["startLine"].as_u64().unwrap();
        assert!(start >= 1);
        if let Some(end) = loc["region"]["endLine"].as_u64() {
            assert!(end >= start);
        }
        assert!(r["partialFingerprints"][FINGERPRINT_KEY].as_str().unwrap().starts_with("F-"));
    }
    for rule in rules {
        assert!(rule["id"].is_string() && rule["shortDescription"]["text"].is_string());
        let ss: f64 = rule["properties"]["security-severity"].as_str().unwrap().parse().unwrap();
        assert!((0.0..=10.0).contains(&ss));
    }
    let first = &results[0];
    assert_eq!(first["ruleId"], "sql-injection");
    assert_eq!(first["level"], "error");
    assert_eq!(
        first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/api/users.ts"
    );
    assert_eq!(first["locations"][0]["physicalLocation"]["region"]["endLine"], 19);
    let text = first["message"]["text"].as_str().unwrap();
    assert!(
        text.starts_with("SQL built from req.query\n\n")
            && text.ends_with("Recommendation: Validate the value before use.")
    );
    let ssrf = rules.iter().find(|r| r["id"] == "ssrf").unwrap();
    assert_eq!(ssrf["defaultConfiguration"]["level"], "error");
}
