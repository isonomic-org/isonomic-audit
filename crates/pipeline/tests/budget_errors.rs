// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a run spent reaches the caller however it ends: a guard adds its
//! totals to the run's `SpendTally` when dropped, and a `process` or
//! `revalidate` that fails after its model calls still reports them.

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use common::budget::{meta, with_findings};
use common::setup;
use isonomic_audit_core::registry::{CancelToken, InvestigateError, RevalidateParams};
use isonomic_audit_pipeline::{
    BudgetGuard, Budgets, RevalidateOptions, SpendTally, process, revalidate,
};
use isonomic_audit_testkit::stub::StubInvestigator;

/// Makes every run's meta file unreadable, so no run can be closed.
fn break_runs(runs: &PathBuf) {
    for e in std::fs::read_dir(runs).unwrap().filter_map(Result::ok) {
        std::fs::write(e.path(), "not a run").unwrap();
    }
}

fn failed() -> InvestigateError {
    InvestigateError::Failed("the answer did not parse".to_owned())
}

#[test]
fn a_dropped_guard_adds_its_spend() {
    let spend = SpendTally::default();
    let guard = BudgetGuard::new(Budgets::default(), CancelToken::new()).reporting(spend.clone());
    guard.meter().add_reply(Some(70), Some(30), Some(0.25));
    guard.record(&meta(10, 0.0));
    assert_eq!(spend.get(), (0, 0.0), "nothing before the guard is dropped");
    drop(guard);
    assert_eq!(spend.get(), (100, 0.25));

    // A second run on the same handle adds to it; a guard not reporting
    // adds nothing.
    let guard = BudgetGuard::new(Budgets::default(), CancelToken::new()).reporting(spend.clone());
    guard.record(&meta(50, 1.0));
    drop(guard);
    let other = BudgetGuard::new(Budgets::default(), CancelToken::new());
    other.meter().add_reply(Some(999), Some(0), Some(9.0));
    drop(other);
    assert_eq!(spend.get(), (150, 1.25));
}

#[tokio::test]
async fn a_failing_process_still_reports_its_spend() {
    let fx = setup(&["a.ts", "b.ts"]);
    fx.add(&["a.ts", "b.ts"]);
    let runs = fx.store.root().runs_dir(&fx.pid).unwrap();
    let stub = Arc::new(StubInvestigator::new().with_investigate(move |p| {
        p.tokens.add_reply(Some(100), Some(0), Some(0.5));
        break_runs(&runs);
        Err(failed())
    }));
    let mut p = fx.params(stub.clone());
    p.batch_size = Some(1);
    p.concurrency = Some(1);
    let spend = SpendTally::default();
    p.spend = spend.clone();
    assert!(process(p).await.is_err(), "the run cannot be closed");
    let calls = stub.investigate_calls.lock().unwrap().len() as u64;
    assert_eq!(calls, 2);
    assert_eq!(spend.get(), (100 * calls, 0.5 * calls as f64));
}

#[tokio::test]
async fn a_failing_revalidate_still_reports_its_spend() {
    let fx = setup(&["a.ts", "b.ts"]);
    with_findings(&fx, &["a.ts", "b.ts"]);
    let runs = fx.store.root().runs_dir(&fx.pid).unwrap();
    let stub =
        Arc::new(StubInvestigator::new().with_revalidate(move |p: &RevalidateParams<'_>| {
            p.tokens.add_reply(Some(100), Some(0), Some(0.5));
            break_runs(&runs);
            Err(failed())
        }));
    let mut o = RevalidateOptions::new(Arc::clone(&fx.store), &fx.pid, stub);
    o.concurrency = Some(1);
    let spend = SpendTally::default();
    o.spend = spend.clone();
    assert!(revalidate(o).await.is_err(), "the run cannot be closed");
    let (tokens, cost) = spend.get();
    assert!(tokens >= 100 && tokens % 100 == 0, "{tokens}");
    assert_eq!(cost, tokens as f64 / 200.0);
}
