// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The triage prompt against R1's own output at the pin
//! (`fixtures/triage-samples/triage.json`, written by `cargo xtask
//! prompts`), and the reading of its answer.

use isonomic_audit_agent::triage::{TriageItem, build_triage_prompt, parse_triage_verdicts};
use isonomic_audit_core::types::{Finding, Impact, Priority};
use serde_json::Value;

#[test]
fn matches_r1_samples() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/triage-samples/triage.json")).unwrap();
    assert_eq!(cases.len(), 3);
    for c in &cases {
        let batch = c["batch"].as_array().unwrap();
        let findings: Vec<(String, Finding)> = batch
            .iter()
            .map(|b| {
                let path = b["record"]["filePath"].as_str().unwrap().to_owned();
                (path, serde_json::from_value(b["finding"].clone()).unwrap())
            })
            .collect();
        let items: Vec<TriageItem<'_>> =
            findings.iter().map(|(p, f)| TriageItem { file_path: p, finding: f }).collect();
        let got = build_triage_prompt(&items, c["projectInfo"].as_str().unwrap());
        assert_eq!(got, c["prompt"].as_str().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn reads_answers() {
    let v = parse_triage_verdicts(
        "Here:\n```json\n[{\"title\":\"A\",\"priority\":\"P0\",\"exploitability\":\"trivial\",\"impact\":\"critical\",\"reasoning\":\"r\"},\
         {\"title\":\"B\",\"priority\":\"P5\",\"exploitability\":\"trivial\",\"impact\":\"low\",\"reasoning\":\"r\"},\
         {\"title\":\"C\",\"priority\":\"skip\",\"exploitability\":\"difficult\",\"impact\":\"low\",\"reasoning\":\"r\"}]\n```",
    )
    .unwrap();
    assert_eq!(v.len(), 2);
    assert_eq!((v[0].priority, v[0].impact), (Priority::P0, Impact::Critical));
    assert_eq!(v[1].priority, Priority::Skip);
    assert_eq!(parse_triage_verdicts("not json").unwrap(), vec![]);
    assert_eq!(parse_triage_verdicts("[]").unwrap(), vec![]);
    assert!(parse_triage_verdicts("{\"a\": 1}").is_err());
}
