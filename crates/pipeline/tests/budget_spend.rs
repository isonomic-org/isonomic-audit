// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a run reports as spent when its calls fail, and concurrent
//! creators of one budget file: the cost a failed call put on the meter
//! is in the outcome and the run's stats, as its tokens are, and every
//! opener of a new budget file runs under the one file that was written.

mod common;

use std::sync::Arc;

use common::budget::with_findings;
use common::setup;
use isonomic_audit_core::Num;
use isonomic_audit_core::registry::{InvestigateError, RevalidateParams};
use isonomic_audit_pipeline::{
    BudgetFile, Budgets, RevalidateOptions, StopReason, process, revalidate,
};
use isonomic_audit_testkit::stub::StubInvestigator;

fn failed() -> InvestigateError {
    InvestigateError::Failed("the answer did not parse".to_owned())
}

#[tokio::test]
async fn process_counts_the_cost_of_failed_batches() {
    let fx = setup(&["a.ts", "b.ts", "c.ts"]);
    fx.add(&["a.ts", "b.ts", "c.ts"]);
    let stub = Arc::new(StubInvestigator::new().with_investigate(|p| {
        p.tokens.add_reply(Some(100), Some(0), Some(1.0));
        Err(failed())
    }));
    let mut p = fx.params(stub.clone());
    p.batch_size = Some(1);
    p.budgets.max_cost_usd = Some(1.5);
    let out = process(p).await.unwrap();
    assert_eq!(out.stopped, Some(StopReason::Cost { limit: 1.5, spent: 2.0 }));
    assert_eq!(stub.investigate_calls.lock().unwrap().len(), 2);
    assert_eq!((out.total_tokens, out.total_cost_usd), (200, Some(2.0)));
    let meta = fx.store.read_run_meta(&fx.pid, &out.run_id).unwrap();
    assert_eq!(meta.stats.total_cost_usd, Some(Num(2.0)));
}

#[tokio::test]
async fn revalidate_counts_the_cost_of_failed_invocations() {
    let fx = setup(&["a.ts", "b.ts", "c.ts"]);
    with_findings(&fx, &["a.ts", "b.ts", "c.ts"]);
    let stub = Arc::new(StubInvestigator::new().with_revalidate(|p: &RevalidateParams<'_>| {
        p.tokens.add_reply(Some(100), Some(0), Some(1.0));
        Err(failed())
    }));
    let mut o = RevalidateOptions::new(Arc::clone(&fx.store), &fx.pid, stub.clone());
    o.concurrency = Some(1);
    o.budgets.max_cost_usd = Some(1.5);
    let out = revalidate(o).await.unwrap();
    assert_eq!(out.stopped, Some(StopReason::Cost { limit: 1.5, spent: 2.0 }));
    assert_eq!((out.total_tokens, out.total_cost_usd), (200, 2.0));
    let meta = fx.store.read_run_meta(&fx.pid, &out.run_id).unwrap();
    assert_eq!(meta.stats.total_cost_usd, Some(Num(2.0)));
}

/// Threads of one process creating the same file: one limit is written,
/// and no opener runs under more than it.
#[test]
fn concurrent_creators_agree_on_one_file() {
    let dir = tempfile::tempdir().unwrap();
    for round in 0..40 {
        let path = dir.path().join(format!("budget-{round}.json"));
        let got: Vec<u64> = std::thread::scope(|s| {
            let opens: Vec<_> = (1..=8u64)
                .map(|i| {
                    let path = path.clone();
                    s.spawn(move || {
                        let own = Budgets { max_tokens: Some(i * 100), ..Default::default() };
                        let (_, b) = BudgetFile::open(&path, &own, 0).unwrap();
                        b.max_tokens.unwrap()
                    })
                })
                .collect();
            opens.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let (file, _) = BudgetFile::open(&path, &Budgets::default(), 0).unwrap();
        let written = file.read().unwrap().max_tokens.unwrap();
        for (i, tokens) in got.iter().enumerate() {
            let own = (i as u64 + 1) * 100;
            assert_eq!(*tokens, written.min(own), "round {round}, opener {own}, file {written}");
        }
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".new."))
            .collect();
        assert!(left.is_empty(), "temporary files left: {left:?}");
    }
}
