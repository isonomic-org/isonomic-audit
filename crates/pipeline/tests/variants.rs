// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Variant analysis after revalidation (spec 5.10, from C6), with the stub
//! model: only for findings of a hand-run audit (a full `process` run),
//! one pass per confirmed root cause, exactly one level, the cap, budgets,
//! cancel and quota, and the variants revalidated with their provenance.

mod common;

use std::sync::Arc;

use common::variants::{audit, hunter, opts, passes};
use isonomic_audit_core::registry::{
    BatchMeta, CancelToken, InvestigateError, RevalidateOutput, RevalidateParams, RevalidateVerdict,
};
use isonomic_audit_core::types::{AnalysisPhase, RunType, Severity, Verdict};
use isonomic_audit_pipeline::{RevalidateOutcome, revalidate};
use isonomic_audit_testkit::stub::StubInvestigator;
use serde_json::json;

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
    assert!(out.stopped.as_ref().is_some_and(|s| s.is_budget()));
    assert!(passes(&stub).is_empty());

    // The first pass crosses the cap: the second does not start, and its
    // variant is left for the next run.
    let fx = audit(&["a.ts", "x.py"], &["b.ts"], false).await;
    let stub = Arc::new(hunter("b.ts"));
    let mut o = opts(&fx, Arc::clone(&stub), 5);
    o.budgets.max_tokens = Some(10);
    let out = revalidate(o).await.unwrap();
    assert_eq!(passes(&stub), ["a.ts"]);
    assert!(out.stopped.as_ref().unwrap().to_string().contains("Token limit"));
    assert!(fx.read("b.ts").findings[0].revalidation.is_none());

    // A quota stop in a pass stops the rest.
    let fx = audit(&["a.ts", "x.py"], &[], false).await;
    let stub =
        Arc::new(StubInvestigator::new().with_investigate(|_| {
            Err(InvestigateError::QuotaExhausted("insufficient_quota".into()))
        }));
    let out = revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    assert_eq!(stub.investigate_calls.lock().unwrap().len(), 1);
    assert_eq!(out.stopped.as_ref().and_then(|s| s.quota()), Some("insufficient_quota"));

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
    let out = revalidate(o).await.unwrap();
    assert_eq!(out.stopped, Some(isonomic_audit_pipeline::StopReason::Cancelled));
    assert_eq!(stub.investigate_calls.lock().unwrap().len(), 1);
}
