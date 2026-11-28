// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Unit tables for finding IDs, path safety, schemas, salvage and merges
//! (ports of R1's core tests, plus vectors computed by R1 at the pin).

use isonomic_audit_core::finding_id::{compute_finding_id, ensure_finding_ids};
use isonomic_audit_core::merge::{append_new_findings, merge_candidates};
use isonomic_audit_core::paths::{DataRoot, assert_safe_file_path, assert_safe_segment};
use isonomic_audit_core::schema::{salvage_file_record, to_pretty_json, to_pretty_json_like};
use isonomic_audit_core::*;
use serde_json::{Value, json};

/// Computed by R1's `computeFindingId` at the pin.
const R1_FINDING_IDS: &[(&str, &str, &str, &str)] = &[
    ("proj", "src/app.ts", "SQL injection", "finding_8796be1a3b229db1"),
    ("proj", "./src/app.ts", "SQL injection", "finding_8796be1a3b229db1"),
    ("proj", "src\\app.ts", "SQL injection", "finding_8796be1a3b229db1"),
    ("proj", "././src/app.ts", "t", "finding_e02b1051cbb628ad"),
    ("other", "src/app.ts", "t", "finding_72accdb6d8805ff6"),
    ("proj", "src/app.ts", "t", "finding_a9773d6705579f63"),
    ("proj", "src/app.ts", "t\u{0}2", "finding_258dc0d61597ad85"),
    ("proj", "src/app.ts", "Ünïcödé — title ✓", "finding_e0381e66ed80d468"),
    ("p", "a/b/c.rs", "", "finding_3a1d4fcc74f36650"),
];

fn finding(title: &str) -> Finding {
    serde_json::from_value(json!({
        "severity": "HIGH", "vulnSlug": "auth-bypass", "title": title, "description": "d",
        "lineNumbers": [1], "recommendation": "r", "confidence": "high"
    }))
    .unwrap()
}

fn record(findings: Vec<Finding>) -> FileRecord {
    let mut r = FileRecord::new("proj", "src/app.ts");
    r.findings = findings;
    r.status = FileStatus::Analyzed;
    r
}

#[test]
fn finding_ids_match_r1() {
    for (p, f, t, want) in R1_FINDING_IDS {
        assert_eq!(compute_finding_id(p, f, t), *want, "{p} {f} {t:?}");
    }
}

#[test]
fn ensure_ids_match_r1_including_collisions() {
    // R1: [dup, dup, dup with the ID of salt 2 already set, x].
    let mut rec = record(vec![finding("dup"), finding("dup"), finding("dup"), finding("x")]);
    rec.findings[2].finding_id = Some(compute_finding_id("proj", "src/app.ts", "dup\u{0}2"));
    assert!(ensure_finding_ids(&mut rec));
    let ids: Vec<_> = rec.findings.iter().map(|f| f.finding_id.clone().unwrap()).collect();
    assert_eq!(
        ids,
        [
            "finding_452bbf5b9510549d",
            "finding_c918da3307b2ac82",
            "finding_bae736d80a699f98",
            "finding_4fd8db536bb85080"
        ]
    );
    assert!(!ensure_finding_ids(&mut rec), "a no-op once IDs exist");
}

#[test]
fn ids_never_follow_mutable_fields() {
    let mut rec = record(vec![finding("a")]);
    ensure_finding_ids(&mut rec);
    let id = rec.findings[0].finding_id.clone();
    rec.findings[0].severity = Severity::Low;
    rec.findings[0].finding_id = None;
    ensure_finding_ids(&mut rec);
    assert_eq!(rec.findings[0].finding_id, id);
}

#[test]
fn path_conventions() {
    let root = DataRoot::new("data");
    assert_eq!(root.files_dir("myapp").unwrap(), std::path::Path::new("data/myapp/files"));
    assert_eq!(
        root.file_record_path("myapp", "src/api/users.ts").unwrap(),
        std::path::Path::new("data/myapp/files/src/api/users.ts.json")
    );
    assert_eq!(
        root.run_meta_path("myapp", "run1").unwrap(),
        std::path::Path::new("data/myapp/runs/run1.json")
    );
}

#[test]
fn path_traversal_table() {
    let root = DataRoot::new("data");
    let cases: &[(&str, &str)] = &[
        ("..", "Invalid projectId"),
        ("../escape", "Invalid projectId"),
        ("/etc/passwd", "Invalid projectId"),
        ("foo\0bar", "null byte"),
    ];
    for (id, want) in cases {
        let e = root.data_dir(id).unwrap_err().to_string();
        assert!(e.contains(want), "{id:?}: {e}");
    }
    for fp in ["../../tmp/evil", "/etc/passwd", "a//b", "a/./b", "a\\b", "", "a\0b"] {
        let e = root.file_record_path("myapp", fp).unwrap_err().to_string();
        assert!(e.contains("Invalid filePath"), "{fp:?}: {e}");
    }
    assert!(
        root.run_meta_path("myapp", "../escape").unwrap_err().to_string().contains("Invalid runId")
    );
    assert!(assert_safe_segment("ok-id", "x").is_ok());
    assert!(assert_safe_file_path("src/a.ts").is_ok());
}

#[test]
fn severities_and_verdicts() {
    for s in ["CRITICAL", "HIGH", "MEDIUM", "HIGH_BUG", "BUG", "LOW"] {
        let v: Severity = serde_json::from_value(json!(s)).unwrap();
        assert_eq!(v.as_str(), s);
    }
    assert!(serde_json::from_value::<Severity>(json!("")).is_err());
    for v in ["true-positive", "false-positive", "fixed", "uncertain", "accepted-risk", "duplicate"]
    {
        let x: Verdict = serde_json::from_value(json!(v)).unwrap();
        assert_eq!(x.as_str(), v);
    }
}

fn raw_record(findings: Value) -> Value {
    json!({
        "filePath": "src/api/users.ts", "projectId": "test", "candidates": [],
        "lastScannedAt": "2026-04-01T14:30:52.000Z", "lastScannedRunId": "run1", "fileHash": "abc",
        "findings": findings, "analysisHistory": [], "status": "analyzed"
    })
}

#[test]
fn salvage_keeps_valid_findings_and_reports_bad_ones() {
    let good = json!({"severity": "HIGH", "vulnSlug": "xss", "title": "XSS via innerHTML", "description": "desc",
        "lineNumbers": [10], "recommendation": "fix", "confidence": "high"});
    let mut bad_sev = good.clone();
    bad_sev["severity"] = json!("INFORMATIONAL");
    let mut bad_lines = good.clone();
    bad_lines["lineNumbers"] = json!(["10"]);
    let out = salvage_file_record(&raw_record(json!([good, bad_sev, bad_lines]))).unwrap();
    assert_eq!(out.record.findings.len(), 1);
    assert_eq!(out.dropped_findings.len(), 2);
    assert_eq!(out.dropped_findings[0].index, 1);
    assert!(out.dropped_findings[0].issues.contains("severity"));
    assert_eq!(out.dropped_findings[1].index, 2);
    assert!(out.dropped_findings[1].issues.contains("lineNumbers"));
}

#[test]
fn salvage_rejects_a_bad_envelope() {
    let mut r = raw_record(json!([]));
    r["status"] = json!("nope");
    assert!(salvage_file_record(&r).unwrap_err().contains("status"));
    assert!(salvage_file_record(&json!("nope")).is_err());
    assert!(salvage_file_record(&Value::Null).is_err());
}

#[test]
fn unknown_fields_survive_a_round_trip() {
    let mut raw = raw_record(
        json!([{"severity": "LOW", "vulnSlug": "x", "title": "t", "description": "d",
        "lineNumbers": [1.5], "recommendation": "r", "confidence": "low", "futureField": {"a": [1, 2]}}]),
    );
    raw["topLevelFuture"] = json!(true);
    raw["analysisHistory"] = json!([{"runId": "r", "investigatedAt": "t", "durationMs": 29140.5,
        "agentType": "a", "model": "m", "modelConfig": {"k": 1}, "findingCount": 0,
        "backendStderr": "tail", "reinvestigateMarker": 10}]);
    let text = to_pretty_json(&raw).unwrap();
    let rec = salvage_file_record(&raw).unwrap().record;
    assert_eq!(rec.findings[0].extra["futureField"], json!({"a": [1, 2]}));
    let again = to_pretty_json_like(&rec, Some(&raw)).unwrap();
    assert_eq!(text, again);
}

#[test]
fn run_meta_round_trip() {
    let raw = json!({"runId": "20260401-a1b2", "projectId": "test", "rootPath": "/path",
        "createdAt": "2026-04-01T14:30:52.000Z", "completedAt": "2026-04-01T15:00:00.000Z",
        "type": "process", "phase": "done",
        "processorConfig": {"agentType": "a", "model": "m", "modelConfig": {"maxTurns": 50}},
        "stats": {"filesProcessed": 3, "findingsCount": 2}});
    let meta: RunMeta = serde_json::from_value(raw.clone()).unwrap();
    assert_eq!(meta.kind, RunType::Process);
    assert_eq!(serde_json::to_value(&meta).unwrap(), raw);
}

fn hit(slug: &str, lines: &[u32], pattern: &str) -> CandidateMatch {
    CandidateMatch::new(slug, lines, "s".into(), pattern)
}

#[test]
fn candidates_merge_without_duplicates() {
    let mut r = FileRecord::new("p", "a.ts");
    assert_eq!(merge_candidates(&mut r, &[hit("xss", &[1, 2], "p1"), hit("xss", &[3], "p1")]), 2);
    assert_eq!(
        merge_candidates(&mut r, &[hit("xss", &[1, 2], "p1"), hit("xss", &[1, 2], "p2")]),
        1
    );
    assert_eq!(r.candidates.len(), 3);
}

#[test]
fn findings_append_by_signature_and_are_stamped() {
    let mut r = record(vec![finding("SQL injection")]);
    ensure_finding_ids(&mut r);
    let original = r.findings[0].clone();
    let n =
        append_new_findings(&mut r, vec![finding("  sql INJECTION "), finding("New one")], "run-2");
    assert_eq!(n, 1);
    assert_eq!(r.findings[0], original, "existing findings are untouched");
    assert_eq!(r.findings[1].produced_by_run_id.as_deref(), Some("run-2"));
    assert!(r.findings[1].finding_id.is_some());
}
