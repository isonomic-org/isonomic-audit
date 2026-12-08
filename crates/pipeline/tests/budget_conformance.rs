// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The budget guard's contract, the same for every user of it: `process`,
//! `revalidate`, the variant passes inside `revalidate`, and the maturity
//! pass. One table of stops (token, cost and duration limits, an outside
//! cancel, a quota stop, two reasons in a row, limits of zero) is run
//! against each user; each run must name the expected reason, start no
//! investigator call after the stop, close its run `done` with the cost
//! spent, and report totals equal to what the investigator spent.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::budget::{Act, After, Hook, Planned, QUOTA, with_findings};
use common::{maturity, setup, variants};
use isonomic_audit_core::registry::CancelToken;
use isonomic_audit_core::types::{FileStatus, RunPhase};
use isonomic_audit_pipeline::maturity::{Pass, PassStatus, maturity as maturity_pass};
use isonomic_audit_pipeline::{Budgets, RevalidateOptions, StopReason, process, revalidate};

const FILES: [&str; 4] = ["a.ts", "b.ts", "c.ts", "d.ts"];
/// One root cause each: four variant passes at most.
const ROOT_CAUSES: [&str; 4] = ["a.ts", "j.java", "m.go", "x.py"];
const SHORT: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum User {
    Process,
    Revalidate,
    Variants,
    Maturity,
}

const USERS: [User; 4] = [User::Process, User::Revalidate, User::Variants, User::Maturity];

/// What the maturity pass reports for a case.
#[derive(Clone, Debug)]
enum Assessed {
    /// Stopped, with the reason's text.
    Stopped(String),
    /// The pass wound down at the limit and gave its final answer.
    WoundDown(&'static str),
}

struct Case {
    name: &'static str,
    budgets: Budgets,
    /// The planned method's acts: its calls, or for the maturity pass the
    /// turns of its one call.
    acts: Vec<Act>,
    /// Calls (turns) that start.
    calls: usize,
    /// Of those, the ones that end with an answer.
    answered: usize,
    /// Tokens and cost spent by the calls that start.
    spent: (u64, f64),
    want: StopReason,
    /// `None`: the case is not run against the maturity pass.
    maturity: Option<Assessed>,
}

fn budgets(tokens: Option<u64>, cost: Option<f64>, duration: Option<Duration>) -> Budgets {
    Budgets { max_tokens: tokens, max_cost_usd: cost, max_duration: duration, require_usage: false }
}

fn wait(outside: bool, then: After) -> Act {
    Act::Wait { outside, then }
}

/// The table.
fn cases() -> Vec<Case> {
    let s = Act::Spend(100, 0.5);
    vec![
        Case {
            name: "token limit",
            budgets: budgets(Some(1000), None, None),
            acts: vec![Act::Spend(600, 0.5); 4],
            calls: 2,
            answered: 2,
            spent: (1200, 1.0),
            want: StopReason::Tokens { limit: 1000, used: 1200 },
            maturity: Some(Assessed::WoundDown("token budget")),
        },
        Case {
            name: "cost limit",
            budgets: budgets(None, Some(1.5), None),
            acts: vec![Act::Spend(100, 1.0); 4],
            calls: 2,
            answered: 2,
            spent: (200, 2.0),
            want: StopReason::Cost { limit: 1.5, spent: 2.0 },
            maturity: Some(Assessed::WoundDown("cost budget")),
        },
        Case {
            name: "duration limit",
            budgets: budgets(None, None, Some(SHORT)),
            acts: vec![s, wait(false, After::Cancelled), s, s],
            calls: 2,
            answered: 1,
            spent: (100, 0.5),
            want: StopReason::Duration { limit: SHORT },
            maturity: Some(Assessed::Stopped(StopReason::Duration { limit: SHORT }.to_string())),
        },
        Case {
            name: "outside cancel",
            budgets: Budgets::default(),
            acts: vec![s, wait(true, After::Cancelled), s, s],
            calls: 2,
            answered: 1,
            spent: (100, 0.5),
            want: StopReason::Cancelled,
            maturity: Some(Assessed::Stopped("cancelled".into())),
        },
        Case {
            name: "quota",
            budgets: budgets(Some(10_000), Some(100.0), None),
            acts: vec![s, Act::Quota, s, s],
            calls: 2,
            answered: 1,
            spent: (100, 0.5),
            want: StopReason::Quota(QUOTA.into()),
            maturity: None,
        },
        Case {
            name: "duration, then a quota stop",
            budgets: budgets(None, None, Some(SHORT)),
            acts: vec![s, wait(false, After::Quota), s, s],
            calls: 2,
            answered: 1,
            spent: (100, 0.5),
            want: StopReason::Duration { limit: SHORT },
            maturity: Some(Assessed::Stopped(StopReason::Duration { limit: SHORT }.to_string())),
        },
        Case {
            name: "duration, then the token limit",
            budgets: budgets(Some(1000), None, Some(SHORT)),
            acts: vec![s, wait(false, After::Spend(5000, 0.0)), s, s],
            calls: 2,
            answered: 2,
            spent: (5100, 0.5),
            want: StopReason::Duration { limit: SHORT },
            maturity: None,
        },
        Case {
            name: "outside cancel, then the cost limit",
            budgets: budgets(None, Some(1.0), None),
            acts: vec![s, wait(true, After::Spend(0, 10.0)), s, s],
            calls: 2,
            answered: 2,
            spent: (100, 10.5),
            want: StopReason::Cancelled,
            maturity: None,
        },
    ]
}

/// Limits of zero: spent before the run starts.
fn zero_cases() -> Vec<Case> {
    let zero = |name, budgets, want: StopReason| Case {
        name,
        budgets,
        acts: vec![Act::Spend(100, 0.5); 4],
        calls: 0,
        answered: 0,
        spent: (0, 0.0),
        maturity: Some(Assessed::Stopped(format!("{want} before the pass"))),
        want,
    };
    vec![
        zero("tokens 0", budgets(Some(0), None, None), StopReason::Tokens { limit: 0, used: 0 }),
        zero("cost 0", budgets(None, Some(0.0), None), StopReason::Cost { limit: 0.0, spent: 0.0 }),
        zero(
            "duration 0",
            budgets(None, None, Some(Duration::ZERO)),
            StopReason::Duration { limit: Duration::ZERO },
        ),
    ]
}

/// What one run reported.
struct Report {
    stub: Arc<Planned>,
    stopped: Option<StopReason>,
    /// The maturity pass.
    pass: Option<Pass>,
    /// The run's phase and its stats' cost, from the store.
    run: Option<(RunPhase, Option<f64>)>,
    /// The outcome's tokens and cost.
    totals: (u64, f64),
    /// Per user: records left pending and unlocked (`process`), verdicts
    /// written (`revalidate`), variant passes run (variants).
    count: usize,
    /// Records marked `error` (`process`).
    errors: usize,
}

fn opts(
    fx: &common::Fixture,
    inv: Arc<Planned>,
    c: &Case,
    cancel: CancelToken,
) -> RevalidateOptions {
    let mut o = RevalidateOptions::new(Arc::clone(&fx.store), &fx.pid, inv);
    o.concurrency = Some(1);
    o.batch_size = Some(1);
    o.budgets = c.budgets;
    o.cancel = cancel;
    o
}

async fn run(user: User, c: &Case) -> Report {
    let outside = CancelToken::new();
    let hook = match user {
        User::Process | User::Variants => Hook::Investigate,
        User::Revalidate => Hook::Revalidate,
        User::Maturity => Hook::Assess,
    };
    let stub = Arc::new(Planned::new(hook, c.acts.clone(), outside.clone()));
    let mut r = Report {
        stub: Arc::clone(&stub),
        stopped: None,
        pass: None,
        run: None,
        totals: (0, 0.0),
        count: 0,
        errors: 0,
    };
    let meta = |fx: &common::Fixture, id: &str| {
        let m = fx.store.read_run_meta(&fx.pid, id).unwrap();
        Some((m.phase, m.stats.total_cost_usd.map(|n| n.get())))
    };
    match user {
        User::Process => {
            let fx = setup(&FILES);
            fx.add(&FILES);
            let mut p = fx.params(stub);
            p.batch_size = Some(1);
            p.budgets = c.budgets;
            p.cancel = outside;
            let out = process(p).await.unwrap();
            r.stopped = out.stopped;
            r.run = meta(&fx, &out.run_id);
            r.totals = (out.total_tokens, out.total_cost_usd.unwrap_or(0.0));
            let recs: Vec<_> = FILES.iter().map(|f| fx.read(f)).collect();
            r.count = recs
                .iter()
                .filter(|x| x.status == FileStatus::Pending && x.locked_by_run_id.is_none())
                .count();
            r.errors = recs.iter().filter(|x| x.status == FileStatus::Error).count();
        }
        User::Revalidate => {
            let fx = setup(&FILES);
            with_findings(&fx, &FILES);
            let out = revalidate(opts(&fx, stub, c, outside)).await.unwrap();
            r.stopped = out.stopped;
            r.run = meta(&fx, &out.run_id);
            r.totals = (out.total_tokens, out.total_cost_usd);
            r.count =
                FILES.iter().filter(|f| fx.read(f).findings[0].revalidation.is_some()).count();
        }
        User::Variants => {
            let fx = variants::audit(&ROOT_CAUSES, &[], false).await;
            let mut o = opts(&fx, stub, c, outside);
            o.max_variant_passes = 5;
            let out = revalidate(o).await.unwrap();
            r.stopped = out.stopped;
            r.run = meta(&fx, &out.run_id);
            r.totals = (out.total_tokens, out.total_cost_usd);
            r.count = out.variant_passes;
        }
        User::Maturity => {
            let fx = maturity::seeded();
            let mut p = maturity::params(&fx, stub);
            p.budgets = c.budgets;
            p.cancel = outside;
            let pass = maturity_pass(p).await.unwrap().pass;
            r.totals = (pass.input_tokens + pass.output_tokens, pass.cost_usd.unwrap_or(0.0));
            r.pass = Some(pass);
        }
    }
    r
}

/// Every assertion of the contract, for one user and one case.
fn check(user: User, c: &Case, r: &Report) {
    let at = format!("{user:?} / {}", c.name);
    let calls = r.stub.calls();
    assert!(calls.iter().all(|x| !x.after_stop), "{at}: a call started after the stop: {calls:?}");
    let spent = r.stub.spent();
    assert_eq!(spent.0, c.spent.0, "{at}: tokens spent");
    assert!((spent.1 - c.spent.1).abs() < 1e-9, "{at}: cost spent {spent:?}");
    assert_eq!(r.totals.0, spent.0, "{at}: outcome tokens");
    assert!((r.totals.1 - spent.1).abs() < 1e-9, "{at}: outcome cost {:?}", r.totals);
    if user == User::Maturity {
        let turns = if c.calls == 0 { 0 } else { 1 };
        assert_eq!(calls.len(), turns, "{at}: one assessment call at most");
        let pass = r.pass.as_ref().unwrap();
        match c.maturity.as_ref().unwrap() {
            Assessed::Stopped(why) => {
                assert_eq!(pass.status, PassStatus::Stopped(why.clone()), "{at}")
            }
            Assessed::WoundDown(limit) => {
                assert_eq!(pass.status, PassStatus::Rated, "{at}");
                assert_eq!(pass.limit.as_deref(), Some(*limit), "{at}");
            }
        }
        assert_eq!(pass.turns as usize, c.answered, "{at}: turns that got a reply");
        return;
    }
    assert_eq!(r.stub.planned_calls(), c.calls, "{at}: calls {calls:?}");
    assert_eq!(r.stopped.as_ref(), Some(&c.want), "{at}");
    let (phase, cost) = r.run.unwrap();
    assert_eq!(phase, RunPhase::Done, "{at}");
    assert!((cost.unwrap() - spent.1).abs() < 1e-9, "{at}: stats cost {cost:?}");
    match user {
        User::Process => {
            assert_eq!(r.count, FILES.len() - c.calls, "{at}: unlaunched files handed back");
            assert_eq!(r.errors, c.calls - c.answered, "{at}: the cancelled or failed batch");
        }
        User::Revalidate => assert_eq!(r.count, c.answered, "{at}: verdicts kept"),
        User::Variants => assert_eq!(r.count, c.calls, "{at}: variant passes"),
        User::Maturity => unreachable!(),
    }
}

async fn conform(user: User, table: Vec<Case>) {
    for c in &table {
        if user == User::Maturity && c.maturity.is_none() {
            continue;
        }
        let r = tokio::time::timeout(Duration::from_secs(20), run(user, c))
            .await
            .unwrap_or_else(|_| panic!("{user:?} / {}: the run did not end", c.name));
        check(user, c, &r);
    }
}

#[tokio::test]
async fn every_user_stops_the_same_way() {
    for user in USERS {
        conform(user, cases()).await;
    }
}

#[tokio::test]
async fn a_limit_of_zero_makes_no_call_for_any_user() {
    for user in USERS {
        conform(user, zero_cases()).await;
    }
}

/// The table itself covers what it claims to: every stop kind for every
/// user, and two reasons in a row.
#[test]
fn the_table_covers_each_stop_kind() {
    let kinds: Vec<&str> = cases()
        .iter()
        .map(|c| match c.want {
            StopReason::Tokens { .. } => "tokens",
            StopReason::Cost { .. } => "cost",
            StopReason::Duration { .. } => "duration",
            StopReason::Cancelled => "cancel",
            StopReason::Quota(_) => "quota",
            StopReason::UsageUnreported => "usage",
        })
        .collect();
    for k in ["tokens", "cost", "duration", "cancel", "quota"] {
        assert!(kinds.contains(&k), "{k}");
    }
    assert!(cases().iter().filter(|c| c.name.contains(", then")).count() >= 2);
    assert_eq!(zero_cases().len(), 3);
}
