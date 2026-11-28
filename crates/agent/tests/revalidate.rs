// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The revalidation loop against the fake model server: a tool call, the
//! answer, an id-repair turn and the refusal check; the JSON repair turn,
//! and its failure written to the debug directory; and a quota stop.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use isonomic_audit_agent::investigator::{ChatInvestigator, LoopConfig};
use isonomic_audit_core::registry::{
    AgentProgress, CancelToken, InvestigateError, Investigator, RawResponseKind, RevalidateOutput,
    RevalidateParams,
};
use isonomic_audit_core::types::{FileRecord, Severity, Verdict};
use isonomic_audit_model::{HttpClient, ModelDescription, RetryPolicy, Unverified};
use isonomic_audit_testkit::fake_server::{FakeServer, Step};
use serde_json::{Map, Value, json};

struct Project {
    _dir: tempfile::TempDir,
    root: PathBuf,
    debug: PathBuf,
}

fn project() -> Project {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/app.ts"), "db.query(`SELECT ${id}`);\n").unwrap();
    Project { debug: dir.path().join("debug"), _dir: dir, root }
}

fn finding(title: &str) -> Value {
    json!({"severity": "HIGH", "vulnSlug": "sql-injection", "title": title,
        "description": "d", "lineNumbers": [1], "recommendation": "r", "confidence": "high"})
}

fn batch() -> Vec<FileRecord> {
    let mut r: FileRecord =
        serde_json::from_value(json!({"filePath": "src/app.ts", "projectId": "p",
        "candidates": [], "lastScannedAt": "", "lastScannedRunId": "", "fileHash": "",
        "findings": [finding("SQL injection"), finding("Second issue"), finding("Third issue")],
        "analysisHistory": [], "status": "analyzed"}))
        .unwrap();
    isonomic_audit_core::finding_id::ensure_finding_ids(&mut r);
    vec![r]
}

fn verdicts(v: Value) -> Step {
    Step::text(&format!("Here you go.\n```json\n{v}\n```"))
}

fn no_refusal() -> Step {
    Step::text("```json\n{\"refused\": false, \"skipped\": []}\n```")
}

fn investigator(s: &FakeServer, p: &Project) -> ChatInvestigator {
    let desc = ModelDescription {
        name: "open-model".into(),
        context_tokens: Some(32_000),
        tool_calls: true,
    };
    let retry =
        RetryPolicy { max_attempts: 1, base: Duration::from_millis(1), jitter: Duration::ZERO };
    let client =
        HttpClient::new(&s.base_url, None, desc, Arc::new(Unverified), retry, true).unwrap();
    let debug = p.debug.clone();
    ChatInvestigator::new(Arc::new(client), LoopConfig::default())
        .with_debug_dir(move |_| Some(debug.clone()))
}

async fn run(
    inv: &ChatInvestigator,
    root: &Path,
) -> (Result<RevalidateOutput, InvestigateError>, Vec<AgentProgress>) {
    let events = Mutex::new(Vec::new());
    let sink = |e: AgentProgress| events.lock().unwrap().push(e);
    let b = batch();
    let out = inv
        .revalidate(RevalidateParams {
            batch: &b,
            project_root: root.to_path_buf(),
            project_info: "A payments service.".into(),
            config: Map::new(),
            force: false,
            only_finding_ids: None,
            cancel: CancelToken::new(),
            project_id: "p".into(),
            on_progress: &sink,
            tokens: Default::default(),
        })
        .await;
    (out, events.into_inner().unwrap())
}

fn user_text(req: &Value) -> String {
    let m = req["messages"].as_array().unwrap().iter().rev().find(|m| m["role"] == "user").unwrap();
    m["content"].as_str().map(str::to_owned).unwrap_or_else(|| m["content"].to_string())
}

#[tokio::test]
async fn answer_id_repair_and_refusal_check() {
    let p = project();
    let s = FakeServer::start(vec![
        Step::tools(&[("c1", "read_file", json!({"path": "src/app.ts"}))]),
        verdicts(json!([
            {"findingId": "F1", "verdict": "true-positive", "reasoning": "reachable", "adjustedSeverity": "CRITICAL"},
            {"findingId": "#2", "verdict": "duplicate", "duplicateOf": "F1", "reasoning": "same line"},
            {"findingId": "F7", "verdict": "false-positive", "reasoning": "guarded"},
            {"findingId": "F8", "verdict": "fixed", "reasoning": "gone"}
        ])),
        verdicts(json!([{"findingId": "F3", "verdict": "false-positive", "reasoning": "guarded"}])),
        no_refusal(),
    ])
    .await;
    let (out, events) = run(&investigator(&s, &p), &p.root).await;
    let out = out.unwrap();
    assert_eq!(out.verdicts.len(), 5);
    assert_eq!(out.verdicts[0].adjusted_severity, Some(Severity::Critical));
    assert_eq!(out.verdicts[1].verdict, Verdict::Duplicate);
    assert_eq!(out.repair_attempts, 1);
    let kinds: Vec<_> = out.raw_responses.iter().map(|r| r.kind).collect();
    assert_eq!(kinds, [RawResponseKind::Initial, RawResponseKind::IdRepair]);
    assert_eq!(out.raw_responses[0].parsed_count, Some(4));
    assert!(!out.meta.refusal.unwrap().refused);
    assert_eq!(out.meta.num_turns, Some(4.0));

    let reqs = s.requests();
    let prompt = reqs[0]["messages"][0]["content"].to_string();
    assert!(prompt.contains("## Project Context\\n\\nA payments service."));
    assert!(prompt.contains("- **Finding ID:** F3"));
    assert!(!prompt.contains("finding_"), "the long IDs never reach the model");
    assert!(!prompt.contains("Recent git history"), "not a repository");
    let id_repair = user_text(&reqs[2]);
    assert!(id_repair.contains("2 verdict(s) were successfully matched"), "{id_repair}");
    assert!(id_repair.contains("- F3 — src/app.ts — \"Third issue\""));
    assert!(id_repair.contains("- \"F7\"\n- \"F8\""));
    assert_eq!(reqs[2]["tool_choice"], "none");
    assert!(user_text(&reqs[3]).contains("Before we wrap up"));
    assert!(events.iter().any(|e| e.message.contains("requesting id-repair (attempt 1/2)")));
    assert!(events.iter().any(|e| e.message.starts_with("Revalidation complete")));
    assert_eq!(s.remaining(), 0);
}

#[tokio::test]
async fn json_repair_turn() {
    let p = project();
    let all = json!([
        {"findingId": "F1", "verdict": "true-positive", "reasoning": "a"},
        {"findingId": "F2", "verdict": "uncertain", "reasoning": "b"},
        {"findingId": "F3", "verdict": "fixed", "reasoning": "c"}
    ]);
    let s = FakeServer::start(vec![
        Step::text("{\"verdict\": \"true-positive\"}"),
        verdicts(all),
        no_refusal(),
    ])
    .await;
    let (out, _) = run(&investigator(&s, &p), &p.root).await;
    let out = out.unwrap();
    assert_eq!(out.verdicts.len(), 3);
    let kinds: Vec<_> = out.raw_responses.iter().map(|r| r.kind).collect();
    assert_eq!(kinds, [RawResponseKind::JsonRepair, RawResponseKind::Initial]);
    assert_eq!(out.raw_responses[0].raw_text, "{\"verdict\": \"true-positive\"}");
    assert!(out.raw_responses[1].raw_text.contains("\"F3\""));
    let ask = user_text(&s.requests()[1]);
    assert!(ask.contains("- F1 — \"SQL injection\"\n- F2 — \"Second issue\""), "{ask}");
    assert_eq!(out.repair_attempts, 0);
}

#[tokio::test]
async fn failed_json_repair_is_written_to_debug() {
    let p = project();
    let s = FakeServer::start(vec![Step::text("not json"), Step::text("still not json")]).await;
    let (out, _) = run(&investigator(&s, &p), &p.root).await;
    let Err(InvestigateError::Failed(msg)) = out else { panic!("{out:?}") };
    assert!(msg.starts_with("JSON repair follow-up also failed"), "{msg}");
    let files: Vec<_> = fs::read_dir(&p.debug).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(files.len(), 1);
    let body = fs::read_to_string(&files[0]).unwrap();
    assert!(body.contains("revalidate") && body.contains("still not json"));
}

#[tokio::test]
async fn quota_during_id_repair_stops() {
    let p = project();
    let s = FakeServer::start(vec![
        verdicts(json!([{"findingId": "F1", "verdict": "true-positive", "reasoning": "a"}])),
        Step::quota(),
    ])
    .await;
    let (out, _) = run(&investigator(&s, &p), &p.root).await;
    assert!(matches!(out, Err(InvestigateError::QuotaExhausted(_))), "{out:?}");
}
