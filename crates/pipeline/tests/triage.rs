// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Triage against the fake model server: selection by severity and
//! `--force`, title matching, batches of thirty, a failed batch, the run.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Fixture, setup};
use isonomic_audit_core::types::{FileStatus, Finding, Impact, Priority, RunPhase, Severity};
use isonomic_audit_model::{HttpClient, ModelDescription, RetryPolicy, Unverified};
use isonomic_audit_pipeline::{TriageOptions, triage};
use isonomic_audit_testkit::fake_server::{FakeServer, Step};
use serde_json::{Value, json};

fn finding(title: &str, sev: &str) -> Finding {
    serde_json::from_value(json!({"severity": sev, "vulnSlug": "xss", "title": title,
        "description": "d", "lineNumbers": [1], "recommendation": "r", "confidence": "medium"}))
    .unwrap()
}

fn add(fx: &Fixture, path: &str, findings: Vec<Finding>) {
    let mut r = fx.pending(path);
    r.status = FileStatus::Analyzed;
    r.findings = findings;
    fx.write(&r);
}

fn verdict(title: &str, priority: &str) -> Value {
    json!({"title": title, "priority": priority, "exploitability": "moderate", "impact": "high", "reasoning": "r"})
}

fn answer(v: Value) -> Step {
    Step::text(&format!("```json\n{v}\n```"))
}

fn opts(fx: &Fixture, s: &FakeServer) -> TriageOptions {
    let desc =
        ModelDescription { name: "small-model".into(), context_tokens: None, tool_calls: false };
    let retry =
        RetryPolicy { max_attempts: 1, base: Duration::from_millis(1), jitter: Duration::ZERO };
    let client =
        HttpClient::new(&s.base_url, None, desc, Arc::new(Unverified), retry, true).unwrap();
    let mut o = TriageOptions::new(Arc::clone(&fx.store), &fx.pid, Arc::new(client));
    o.concurrency = Some(1);
    o
}

#[tokio::test]
async fn triages_medium_findings_by_title() {
    let fx = setup(&["a.ts", "b.ts"]);
    add(&fx, "a.ts", vec![finding("XSS in search", "MEDIUM"), finding("RCE", "CRITICAL")]);
    add(&fx, "b.ts", vec![finding("Open redirect", "MEDIUM")]);
    let s = FakeServer::start(vec![answer(json!([
        verdict("XSS in search", "P1"),
        verdict("Open redirect", "skip"),
        verdict("not one of ours", "P0")
    ]))])
    .await;
    let out = triage(opts(&fx, &s)).await.unwrap();
    assert_eq!((out.triaged, out.p1, out.skip, out.p0), (2, 1, 1, 0));
    let a = fx.read("a.ts");
    let t = a.findings[0].triage.as_ref().unwrap();
    assert_eq!((t.priority, t.impact), (Priority::P1, Impact::High));
    assert_eq!(t.model, "small-model");
    assert!(a.findings[1].triage.is_none(), "other severities are left alone");
    assert_eq!(fx.read("b.ts").findings[0].triage.as_ref().unwrap().priority, Priority::Skip);

    let req = &s.requests()[0];
    assert_eq!(req["tool_choice"], "none");
    assert!(req.get("tools").is_none_or(|t| t.as_array().is_none_or(|a| a.is_empty())));
    let prompt = req["messages"][0]["content"].to_string();
    assert!(
        prompt.contains("### 1. XSS in search") && prompt.contains("### 2. Open redirect"),
        "{prompt}"
    );

    let meta = fx.store.read_run_meta(&fx.pid, out.run_id.as_ref().unwrap()).unwrap();
    assert_eq!(meta.phase, RunPhase::Done);
    assert_eq!(meta.processor_config.unwrap().agent_type, "triage");

    // Already triaged: nothing to do, no call, no run.
    let out = triage(opts(&fx, &s)).await.unwrap();
    assert_eq!(out, Default::default());
    assert_eq!(s.requests().len(), 1);
}

#[tokio::test]
async fn severity_force_limit_and_batches_of_thirty() {
    let fx = setup(&["a.ts"]);
    let titles: Vec<String> = (0..35).map(|i| format!("high {i}")).collect();
    let mut fs: Vec<Finding> = titles.iter().map(|t| finding(t, "HIGH")).collect();
    fs[0].triage = Some(serde_json::from_value(json!({"priority": "P2", "exploitability": "difficult",
        "impact": "low", "reasoning": "old", "triagedAt": "2026-01-01T00:00:00.000Z", "model": "m"})).unwrap());
    add(&fx, "a.ts", fs);
    let all = |range: std::ops::Range<usize>| {
        answer(Value::Array(range.map(|i| verdict(&format!("high {i}"), "P0")).collect()))
    };
    let s = FakeServer::start(vec![all(0..30), all(30..35)]).await;
    let mut o = opts(&fx, &s);
    o.severity = Severity::High;
    o.force = true;
    let out = triage(o).await.unwrap();
    assert_eq!((out.triaged, out.p0), (35, 35));
    assert_eq!(s.requests().len(), 2);
    assert!(
        fx.read("a.ts")
            .findings
            .iter()
            .all(|f| f.triage.as_ref().unwrap().priority == Priority::P0)
    );

    let s2 = FakeServer::start(vec![answer(json!([]))]).await;
    let mut o2 = opts(&fx, &s2);
    o2.severity = Severity::High;
    o2.force = true;
    o2.limit = Some(3);
    let out = triage(o2).await.unwrap();
    assert_eq!(out.triaged, 0);
    let prompt = s2.requests()[0]["messages"][0]["content"].to_string();
    assert!(prompt.contains("### 3. high 2") && !prompt.contains("### 4."), "{prompt}");
}

#[tokio::test]
async fn failed_batch_is_reported_and_unparseable_answers_triage_nothing() {
    let fx = setup(&["a.ts"]);
    let titles: Vec<String> = (0..31).map(|i| format!("m {i}")).collect();
    add(&fx, "a.ts", titles.iter().map(|t| finding(t, "MEDIUM")).collect());
    let s = FakeServer::start(vec![
        Step::error(500, "server_error", "boom"),
        Step::text("I cannot do that."),
    ])
    .await;
    let out = triage(opts(&fx, &s)).await.unwrap();
    assert_eq!((out.triaged, out.failed_batches), (0, 1));
    assert!(fx.read("a.ts").findings.iter().all(|f| f.triage.is_none()));
}
