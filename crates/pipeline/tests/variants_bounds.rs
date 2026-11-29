// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Variant analysis, the bounds (spec 5.10): no pass under a `process`
//! run's ID, a resumed run neither repeats nor exceeds its passes, the
//! findings a pass adds are capped and merged, the target files are
//! capped and enforced, only this run's verdicts count, files of no known
//! language get none, and a store error is a warning.

mod common;

use std::sync::Arc;

use common::variants::{audit, audit_more, hunter, hunter_with, opts, passes, variant};
use isonomic_audit_core::registry::InvestigateError;
use isonomic_audit_core::types::{FileRecord, RunPhase};
use isonomic_audit_pipeline::{MAX_VARIANT_TARGETS, revalidate};
use isonomic_audit_testkit::stub::StubInvestigator;

#[tokio::test]
async fn no_pass_under_a_process_runs_id() {
    // x.py comes from a second hand-run audit; revalidating under the
    // first audit's run ID records the verdicts there and hunts nothing.
    let fx = audit(&["a.ts"], &["b.ts"], false).await;
    audit_more(&fx, &["x.py"]).await;
    let first = fx.read("a.ts").findings[0].produced_by_run_id.clone().unwrap();
    assert_ne!(fx.read("x.py").findings[0].produced_by_run_id.as_ref(), Some(&first));
    let stub = Arc::new(hunter("b.ts"));
    let mut o = opts(&fx, Arc::clone(&stub), 5);
    o.run_id = Some(first.clone());
    let out = revalidate(o).await.unwrap();
    assert_eq!(out.true_positives, 2);
    assert!(passes(&stub).is_empty());
}

#[tokio::test]
async fn a_resumed_run_does_not_repeat_its_passes() {
    // Everything checked again under the same run: the pass is not run
    // again, and the cap counts it.
    let fx = audit(&["a.ts", "x.py"], &["b.ts"], false).await;
    let stub = Arc::new(hunter("b.ts"));
    let first = revalidate(opts(&fx, Arc::clone(&stub), 1)).await.unwrap();
    assert_eq!((passes(&stub), first.variant_root_causes_skipped), (vec!["a.ts".into()], 1));
    let stub = Arc::new(hunter("b.ts"));
    let mut o = opts(&fx, Arc::clone(&stub), 1);
    (o.run_id, o.force) = (Some(first.run_id.clone()), true);
    let again = revalidate(o).await.unwrap();
    assert!(passes(&stub).is_empty());
    assert_eq!(again.variant_root_causes_skipped, 1);

    // A failed pass is recorded and not retried either.
    let fx = audit(&["a.ts"], &[], false).await;
    let failing = StubInvestigator::new()
        .with_investigate(|_| Err(InvestigateError::Failed("unparseable".into())));
    let first = revalidate(opts(&fx, Arc::new(failing), 5)).await.unwrap();
    assert_eq!(first.variant_errors, 1);
    let entry = fx.read("a.ts").analysis_history.last().cloned().unwrap();
    assert_eq!(entry.model_config["variantError"], "unparseable");
    let stub = Arc::new(hunter("a.ts"));
    let mut o = opts(&fx, Arc::clone(&stub), 5);
    (o.run_id, o.force) = (Some(first.run_id), true);
    revalidate(o).await.unwrap();
    assert!(passes(&stub).is_empty());
}

#[tokio::test]
async fn a_resumed_run_runs_the_passes_a_budget_stopped() {
    let fx = audit(&["a.ts", "x.py"], &["b.ts"], false).await;
    let stub = Arc::new(hunter("b.ts"));
    let mut o = opts(&fx, Arc::clone(&stub), 5);
    o.budgets.max_tokens = Some(10);
    let first = revalidate(o).await.unwrap();
    assert_eq!(passes(&stub), ["a.ts"]);
    assert!(fx.read("b.ts").findings[0].revalidation.is_none());

    // Resumed without --force: the variant left over is revalidated, and
    // the pass the budget stopped runs.
    let stub = Arc::new(hunter("none"));
    let mut o = opts(&fx, Arc::clone(&stub), 5);
    o.run_id = Some(first.run_id.clone());
    let again = revalidate(o).await.unwrap();
    assert_eq!(passes(&stub), ["x.py"]);
    let rv = fx.read("b.ts").findings[0].revalidation.clone().unwrap();
    assert_eq!(rv.run_id, first.run_id);
    assert_eq!(again.revalidated, 1);

    // Nothing left to revalidate: the resumed run still runs the pass.
    let fx = audit(&["a.ts", "x.py"], &[], false).await;
    let stub = Arc::new(hunter("none"));
    let mut o = opts(&fx, Arc::clone(&stub), 5);
    o.budgets.max_tokens = Some(10);
    let first = revalidate(o).await.unwrap();
    assert_eq!(passes(&stub), ["a.ts"]);
    let stub = Arc::new(hunter("none"));
    let mut o = opts(&fx, Arc::clone(&stub), 5);
    o.run_id = Some(first.run_id);
    let again = revalidate(o).await.unwrap();
    assert_eq!((passes(&stub), again.requested), (vec!["x.py".to_owned()], 0));
}

#[tokio::test]
async fn a_pass_adds_at_most_ten_findings_and_merges_identical_ones() {
    let fx = audit(&["a.ts"], &["b.ts", "c.ts"], false).await;
    let stub = Arc::new(hunter_with(|_| {
        vec![
            ("b.ts".into(), (0..500).map(|_| variant("same".into())).collect()),
            ("c.ts".into(), (0..12).map(|i| variant(format!("distinct {i}"))).collect()),
        ]
    }));
    let out = revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    assert_eq!(fx.read("b.ts").findings.len(), 1, "identical findings merged");
    assert_eq!(fx.read("c.ts").findings.len(), 9, "ten in all");
    assert_eq!(out.variant_findings, 10);
    assert_eq!(stub.revalidate_calls.lock().unwrap().len(), 3, "one per file revalidated");
    assert!(out.warnings.iter().any(|w| w.contains("3 finding(s) over the cap of 10")));
}

#[tokio::test]
async fn the_targets_are_capped_and_enforced() {
    let plain: Vec<String> = (0..MAX_VARIANT_TARGETS + 5).map(|i| format!("t{i:03}.ts")).collect();
    let mut all: Vec<&str> = plain.iter().map(String::as_str).collect();
    all.push("x.py");
    let fx = audit(&["a.ts"], &all, false).await;
    // The model also answers for a file it was not given.
    let stub = Arc::new(hunter_with(|_| {
        vec![
            ("x.py".into(), vec![variant("off target".into())]),
            ("t000.ts".into(), vec![variant("on target".into())]),
        ]
    }));
    let out = revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    let batch = stub.investigate_calls.lock().unwrap()[0].batch.clone();
    assert_eq!(batch.len(), MAX_VARIANT_TARGETS);
    assert_eq!(batch[0].file_path, "a.ts");
    assert!(fx.read("x.py").findings.is_empty(), "not a target");
    assert_eq!(fx.read("t000.ts").findings.len(), 1);
    assert_eq!(out.variant_findings, 1);
}

#[tokio::test]
async fn only_this_runs_confirmations_count() {
    // a.ts was confirmed by an earlier run; this run confirms only x.py.
    let fx = audit(&["a.ts"], &["b.ts"], false).await;
    revalidate(opts(&fx, Arc::new(StubInvestigator::new()), 0)).await.unwrap();
    audit_more(&fx, &["x.py"]).await;
    let stub = Arc::new(hunter("none"));
    revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    assert_eq!(passes(&stub), ["x.py"]);
}

#[tokio::test]
async fn files_of_no_known_language_get_no_pass() {
    let fx = audit(&["Dockerfile"], &["b.ts"], false).await;
    let stub = Arc::new(hunter("b.ts"));
    let out = revalidate(opts(&fx, Arc::clone(&stub), 5)).await.unwrap();
    assert_eq!(out.true_positives, 1);
    assert!(passes(&stub).is_empty());
}

#[tokio::test]
async fn a_store_error_in_the_phase_is_a_warning() {
    let fx = audit(&["a.ts"], &["b.ts"], false).await;
    let stub = Arc::new(hunter("b.ts"));
    let mut o = opts(&fx, Arc::clone(&stub), 5);
    // Writing the source's provenance entry fails: its record path turns
    // into a directory just before the write.
    let record = fx.store.root().file_record_path(&fx.pid, "a.ts").unwrap();
    o.enrich = Some(Arc::new(move |r: &mut FileRecord, _: &std::path::Path| {
        let variant_entry =
            r.analysis_history.iter().any(|h| h.model_config.contains_key("variantOf"));
        if r.file_path == "a.ts" && variant_entry {
            std::fs::remove_file(&record).unwrap();
            std::fs::create_dir_all(record.join("blocker")).unwrap();
        }
        Ok(())
    }));
    let out = revalidate(o).await.unwrap();
    assert_eq!(out.true_positives, 1, "the verdicts stand");
    assert_eq!(out.variant_errors, 1);
    assert!(out.warnings.iter().any(|w| w.contains("variant pass")), "{:?}", out.warnings);
    let meta = fx.store.read_run_meta(&fx.pid, &out.run_id).unwrap();
    assert_eq!(meta.phase, RunPhase::Done);
    assert_eq!(meta.stats.true_positives.map(|n| n.get()), Some(1.0));
}
