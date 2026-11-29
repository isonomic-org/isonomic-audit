// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Variant analysis after revalidation (spec 5.10, from C6), with the stub
//! model: only for findings of a hand-run audit (a full `process` run),
//! one pass per confirmed root cause, exactly one level, the cap, budgets,
//! cancel and quota, and the variants revalidated with their provenance.

mod common;

use std::sync::Arc;

use common::{Fixture, setup, usage};
use isonomic_audit_core::registry::{
    BatchMeta, CancelToken, InvestigateError, InvestigateOutput, InvestigateParams,
    InvestigateResult, RevalidateOutput, RevalidateParams, RevalidateVerdict,
};
use isonomic_audit_core::types::{AnalysisPhase, Finding, RunType, Severity, Verdict};
use isonomic_audit_pipeline::{RevalidateOptions, RevalidateOutcome, process, revalidate};
use isonomic_audit_testkit::stub::StubInvestigator;
use serde_json::json;

/// Runs `process` with the default stub (one finding per file with a
/// scanner hit) over `hits` and `plain` files; `direct` runs it over the
/// file list, as the pull request job does.
async fn audit(hits: &[&str], plain: &[&str], direct: bool) -> Fixture {
    let all: Vec<&str> = hits.iter().chain(plain).copied().collect();
    let fx = setup(&all);
    fx.add(hits);
    for p in plain {
        fx.write(&isonomic_audit_core::FileRecord::new(&fx.pid, p));
    }
    let mut p = fx.params(Arc::new(StubInvestigator::new()));
    if direct {
        p.file_paths = Some(all.iter().map(|s| s.to_string()).collect());
    }
    process(p).await.unwrap();
    fx
}

fn variant(title: String) -> Finding {
    serde_json::from_value(json!({"severity": "MEDIUM", "vulnSlug": "variant-bypass",
        "title": title, "description": "same root cause", "lineNumbers": [2],
        "recommendation": "x", "confidence": "medium"}))
    .unwrap()
}

fn is_variant(p: &InvestigateParams<'_>) -> bool {
    p.config.contains_key("variantOf")
}

/// A variant pass reports one variant in `into` (when it is a target) and
/// costs 0.1 and 20 tokens.
fn hunter(into: &'static str) -> StubInvestigator {
    StubInvestigator::new().with_investigate(move |p| {
        assert!(is_variant(p), "only variant passes investigate here");
        let of = p.config["variantOf"].as_str().unwrap().to_owned();
        Ok(InvestigateOutput {
            results: p
                .batch
                .iter()
                .filter(|r| r.file_path == into)
                .map(|r| InvestigateResult {
                    file_path: r.file_path.clone(),
                    findings: vec![variant(format!("variant of {of}"))],
                })
                .collect(),
            meta: BatchMeta {
                duration_ms: 1.0,
                cost_usd: Some(0.1),
                usage: Some(usage(10, 10, 0, 0)),
                ..Default::default()
            },
        })
    })
}

fn opts(fx: &Fixture, inv: Arc<StubInvestigator>, max: usize) -> RevalidateOptions {
    let mut o = RevalidateOptions::new(Arc::clone(&fx.store), &fx.pid, inv);
    o.concurrency = Some(1);
    o.max_variant_passes = max;
    o
}

/// The `variantOfFile` of each variant pass, in order.
fn passes(s: &StubInvestigator) -> Vec<String> {
    let calls = s.investigate_calls.lock().unwrap();
    calls.iter().map(|c| c.config["variantOfFile"].as_str().unwrap().to_owned()).collect()
}

#[tokio::test]
async fn a_hand_run_audit_gets_a_pass_and_its_variants_are_revalidated() {
    let fx = audit(&["a.ts"], &["b.ts", "c.js", "x.py"], false).await;
    let stub = Arc::new(hunter("b.ts"));
    let out = revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    assert_eq!(passes(&stub), ["a.ts"]);
    let call = stub.investigate_calls.lock().unwrap()[0].clone();
    let targets: Vec<&str> = call.batch.iter().map(|r| r.file_path.as_str()).collect();
    assert_eq!(targets, ["a.ts", "b.ts", "c.js"], "same language family, the source first");
    assert!(call.batch.iter().all(|r| r.candidates.is_empty() && r.findings.is_empty()));
    assert!(call.prompt_template.contains("## Variant analysis"));
    assert!(call.prompt_template.contains("File: a.ts\n"));
    let original = fx.read("a.ts").findings[0].clone();
    let id = original.finding_id.clone().unwrap();
    assert_eq!(call.config["variantOf"], id.as_str());

    // The variant is this run's finding and got this run's verdict.
    let b = fx.read("b.ts");
    assert_eq!(b.findings.len(), 1);
    let v = &b.findings[0];
    assert_eq!(v.produced_by_run_id.as_deref(), Some(out.run_id.as_str()));
    let rv = v.revalidation.as_ref().expect("the variant was revalidated");
    assert_eq!((rv.verdict, rv.run_id.as_str()), (Verdict::TruePositive, out.run_id.as_str()));
    let asked = stub.revalidate_calls.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[1].only_finding_ids, Some(vec![v.finding_id.clone().unwrap()]));
    assert_eq!((out.requested, out.true_positives, out.revalidated), (2, 2, 2));
    assert_eq!((out.variant_passes, out.variant_findings, out.variant_errors), (1, 1, 0));

    // Provenance, in the analysis entries' modelConfig.
    let entry = b
        .analysis_history
        .iter()
        .find(|h| h.model_config.contains_key("variantOf"))
        .expect("provenance entry");
    assert_eq!(entry.phase, Some(AnalysisPhase::Revalidate));
    assert_eq!(entry.run_id, out.run_id);
    assert_eq!(entry.model_config["variantOfFile"], "a.ts");
    assert_eq!(entry.model_config["variantFindings"], json!([v.finding_id]));
    let src = fx.read("a.ts");
    let src_entry = src.analysis_history.iter().find(|h| h.model_config.contains_key("variantOf"));
    assert_eq!(src_entry.unwrap().model_config["variantOf"], id.as_str());
    assert!(!src_entry.unwrap().model_config.contains_key("variantFindings"));

    // The pass's cost is in the totals, split over the two entries.
    assert!((out.total_cost_usd - 0.1).abs() < 1e-9);
    assert_eq!(entry.cost_usd.map(|c| c.get()), Some(0.05));
    let meta = fx.store.read_run_meta(&fx.pid, &out.run_id).unwrap();
    assert_eq!(meta.kind, RunType::Revalidate);
    assert!((meta.stats.total_cost_usd.unwrap().get() - 0.1).abs() < 1e-9);
}

#[tokio::test]
async fn no_pass_outside_hand_run_audits_or_when_off() {
    // A run over a file list (the pull request job runs over a diff).
    let fx = audit(&["a.ts"], &["b.ts"], true).await;
    let stub = Arc::new(hunter("b.ts"));
    let out = revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    assert_eq!(out.true_positives, 1, "the finding was confirmed");
    assert!(passes(&stub).is_empty());
    assert_eq!(out.variant_passes, 0);

    // A hand-run audit with the passes turned off.
    let fx = audit(&["a.ts"], &["b.ts"], false).await;
    let stub = Arc::new(hunter("b.ts"));
    revalidate(opts(&fx, Arc::clone(&stub), 0)).await.unwrap();
    assert!(passes(&stub).is_empty());

    // Findings with no producing run on record.
    let fx = audit(&["a.ts"], &["b.ts"], false).await;
    let mut r = fx.read("a.ts");
    r.findings[0].produced_by_run_id = None;
    fx.write(&r);
    let stub = Arc::new(hunter("b.ts"));
    revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    assert!(passes(&stub).is_empty());
}

#[tokio::test]
async fn one_pass_per_confirmed_root_cause() {
    // a.ts and b.js share slug and language; x.py is another root cause.
    let fx = audit(&["a.ts", "b.js", "x.py"], &[], false).await;
    let stub = Arc::new(hunter("none"));
    let out = revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    assert_eq!(out.true_positives, 3);
    assert_eq!(passes(&stub), ["a.ts", "x.py"]);
    let py = stub.investigate_calls.lock().unwrap()[1].batch.clone();
    assert_eq!(py.iter().map(|r| r.file_path.as_str()).collect::<Vec<_>>(), ["x.py"]);
    assert_eq!(out.variant_findings, 0);

    // A finding not confirmed gets none.
    let fx = audit(&["a.ts"], &[], false).await;
    let fp = StubInvestigator::new().with_revalidate(|p: &RevalidateParams<'_>| {
        Ok(RevalidateOutput {
            verdicts: p.batch[0]
                .findings
                .iter()
                .map(|f| RevalidateVerdict {
                    finding_id: f.finding_id.clone(),
                    file_path: None,
                    title: None,
                    verdict: Verdict::FalsePositive,
                    reasoning: "x".into(),
                    adjusted_severity: None,
                    duplicate_of: None,
                })
                .collect(),
            ..Default::default()
        })
    });
    let stub = Arc::new(fp);
    revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    assert!(passes(&stub).is_empty());
}

#[tokio::test]
async fn variants_never_get_a_pass_of_their_own() {
    let fx = audit(&["a.ts"], &["b.ts"], false).await;
    let stub = Arc::new(hunter("b.ts"));
    let first = revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    assert_eq!(passes(&stub), ["a.ts"]);
    assert_eq!(first.true_positives, 2, "the variant was confirmed too");

    // Re-checking everything confirms both again; only the original, a
    // hand-run audit's finding, gets a pass.
    let stub = Arc::new(hunter("c.ts"));
    let mut o = opts(&fx, Arc::clone(&stub), 5);
    o.force = true;
    let second = revalidate(o).await.unwrap();
    assert_eq!(second.true_positives, 2);
    assert_eq!(passes(&stub), ["a.ts"]);
}

#[tokio::test]
async fn the_cap_takes_the_most_severe_root_causes() {
    let fx = audit(&["a.ts", "m.go", "x.py"], &[], false).await;
    let mut r = fx.read("x.py");
    r.findings[0].severity = Severity::Critical;
    fx.write(&r);
    let stub = Arc::new(hunter("none"));
    let out = revalidate(opts(&fx, Arc::clone(&stub), 2)).await.unwrap();
    assert_eq!(passes(&stub), ["x.py", "a.ts"]);
    assert_eq!((out.variant_passes, out.variant_root_causes_skipped), (2, 1));
}

#[tokio::test]
async fn budgets_quota_and_cancel_stop_the_passes() {
    // The revalidation batches use 4 tokens: no pass starts.
    let fx = audit(&["a.ts", "x.py"], &["b.ts"], false).await;
    let stub = Arc::new(hunter("b.ts"));
    let mut o = opts(&fx, Arc::clone(&stub), 5);
    o.budgets.max_tokens = Some(4);
    let out = revalidate(o).await.unwrap();
    assert!(out.budget_reached.is_some());
    assert!(passes(&stub).is_empty());

    // The first pass crosses the cap: the second does not start, and its
    // variant is left for the next run.
    let fx = audit(&["a.ts", "x.py"], &["b.ts"], false).await;
    let stub = Arc::new(hunter("b.ts"));
    let mut o = opts(&fx, Arc::clone(&stub), 5);
    o.budgets.max_tokens = Some(10);
    let out = revalidate(o).await.unwrap();
    assert_eq!(passes(&stub), ["a.ts"]);
    assert!(out.budget_reached.as_deref().unwrap().contains("Token limit"));
    assert!(fx.read("b.ts").findings[0].revalidation.is_none());

    // A quota stop in a pass stops the rest.
    let fx = audit(&["a.ts", "x.py"], &[], false).await;
    let stub =
        Arc::new(StubInvestigator::new().with_investigate(|_| {
            Err(InvestigateError::QuotaExhausted("insufficient_quota".into()))
        }));
    let out = revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    assert_eq!(stub.investigate_calls.lock().unwrap().len(), 1);
    assert_eq!(out.quota_exhausted.as_deref(), Some("insufficient_quota"));

    // Any other failure is counted and the next pass runs.
    let fx = audit(&["a.ts", "x.py"], &[], false).await;
    let stub = Arc::new(
        StubInvestigator::new()
            .with_investigate(|_| Err(InvestigateError::Failed("unparseable".into()))),
    );
    let out: RevalidateOutcome = revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    assert_eq!((out.variant_passes, out.variant_errors), (2, 2));

    // Cancelled during the first pass: no second one, and the run says so.
    let fx = audit(&["a.ts", "x.py"], &["b.ts"], false).await;
    let cancel = CancelToken::new();
    let during = cancel.clone();
    let stub = Arc::new(StubInvestigator::new().with_investigate(move |p| {
        during.cancel();
        Ok(common::empty_results(p.batch, BatchMeta::default()))
    }));
    let mut o = opts(&fx, Arc::clone(&stub), 5);
    o.cancel = cancel;
    let err = revalidate(o).await.unwrap_err();
    assert!(err.to_string().contains("cancelled"));
    assert_eq!(stub.investigate_calls.lock().unwrap().len(), 1);
}
