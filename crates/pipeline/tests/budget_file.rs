// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The budget file shared between commands (`--budget-file`) and the
//! budget guard on its own: creating, reading and spending with fixed
//! clock values, what a later command may still spend, one creator
//! winning, hostile file contents refused without a panic, properties of
//! the parser and of `remaining`, and the guard's checks, usage rule and
//! cancel handling.

use std::path::{Path, PathBuf};
use std::time::Duration;

use isonomic_audit_core::Num;
use isonomic_audit_core::registry::{BatchMeta, CancelToken, InvestigateError};
use isonomic_audit_core::types::Usage;
use isonomic_audit_pipeline::budget::file::{Ledger, MAX_BYTES, VERSION};
use isonomic_audit_pipeline::{BudgetFile, BudgetFileError, BudgetGuard, Budgets, StopReason};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use serde_json::{Value, json};

const T0: i64 = 1_800_000_000_000;
const KEYS: [&str; 7] =
    ["version", "maxTokens", "maxCostUsd", "deadlineMs", "requireUsage", "tokensUsed", "costUsd"];

fn own(tokens: Option<u64>, cost: Option<f64>, secs: Option<u64>) -> Budgets {
    Budgets {
        max_tokens: tokens,
        max_cost_usd: cost,
        max_duration: secs.map(Duration::from_secs),
        require_usage: false,
    }
}

fn path(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("job").join("budget.json")
}

fn on_disk(p: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn create_read_spend_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let p = path(&dir);
    let mine = own(Some(1000), Some(2.0), Some(60));
    let (file, b) = BudgetFile::open(&p, &mine, T0).unwrap();
    assert_eq!(b, mine, "the creator runs under its own limits");
    assert_eq!(file.path(), p);
    let want = Ledger {
        max_tokens: Some(1000),
        max_cost_usd: Some(2.0),
        deadline_ms: Some(T0 + 60_000),
        require_usage: false,
        tokens_used: 0,
        cost_usd: 0.0,
    };
    assert_eq!(file.read().unwrap(), want);
    let l = file.spend(300, 0.5).unwrap();
    assert_eq!((l.tokens_used, l.cost_usd), (300, 0.5));
    assert_eq!(file.read().unwrap(), Ledger { tokens_used: 300, cost_usd: 0.5, ..want });
    assert_eq!(on_disk(&p)["version"], VERSION);
}

#[test]
fn a_later_command_gets_what_is_left() {
    let dir = tempfile::tempdir().unwrap();
    let p = path(&dir);
    let (file, _) = BudgetFile::open(&p, &own(Some(1000), Some(2.0), Some(60)), T0).unwrap();
    file.spend(300, 0.5).unwrap();
    let (_, b) = BudgetFile::open(&p, &Budgets::default(), T0 + 30_000).unwrap();
    assert_eq!(b, own(Some(700), Some(1.5), Some(30)));

    // Its own limits win where they are lower, and only there.
    let (_, b) = BudgetFile::open(&p, &own(Some(100), Some(0.25), Some(5)), T0 + 30_000).unwrap();
    assert_eq!(b, own(Some(100), Some(0.25), Some(5)));
    let (_, b) = BudgetFile::open(&p, &own(Some(5000), Some(1.0), Some(900)), T0 + 30_000).unwrap();
    assert_eq!(b, own(Some(700), Some(1.0), Some(30)));

    // A limit the file does not hold is the command's own; usage is
    // required when either asks for it.
    let dir = tempfile::tempdir().unwrap();
    let p = path(&dir);
    let first = Budgets { require_usage: true, ..own(Some(10), None, None) };
    BudgetFile::open(&p, &first, T0).unwrap();
    let (_, b) = BudgetFile::open(&p, &own(None, Some(3.0), Some(9)), T0).unwrap();
    assert_eq!(b, Budgets { require_usage: true, ..own(Some(10), Some(3.0), Some(9)) });
}

#[test]
fn nothing_left_is_a_zero_limit_and_the_guard_starts_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let p = path(&dir);
    let (file, _) = BudgetFile::open(&p, &own(Some(1000), None, Some(60)), T0).unwrap();

    // The deadline has passed.
    let (_, b) = BudgetFile::open(&p, &Budgets::default(), T0 + 61_000).unwrap();
    assert_eq!(b.max_duration, Some(Duration::ZERO));
    let g = BudgetGuard::new(b, CancelToken::new());
    assert!(g.is_stopped() && g.stop().is_cancelled());
    assert_eq!(g.stopped(), Some(StopReason::Duration { limit: Duration::ZERO }));

    // Every token spent, and more.
    file.spend(1200, 0.0).unwrap();
    let (_, b) = BudgetFile::open(&p, &Budgets::default(), T0 + 1_000).unwrap();
    assert_eq!(b.max_tokens, Some(0));
    let g = BudgetGuard::new(b, CancelToken::new());
    assert_eq!(g.stopped(), Some(StopReason::Tokens { limit: 0, used: 0 }));

    // The whole cost spent.
    let dir = tempfile::tempdir().unwrap();
    let p = path(&dir);
    let (file, _) = BudgetFile::open(&p, &own(None, Some(1.0), None), T0).unwrap();
    file.spend(0, 1.25).unwrap();
    let (_, b) = BudgetFile::open(&p, &Budgets::default(), T0).unwrap();
    assert_eq!(b.max_cost_usd, Some(0.0));
    let g = BudgetGuard::new(b, CancelToken::new());
    assert_eq!(g.stopped(), Some(StopReason::Cost { limit: 0.0, spent: 0.0 }));
}

#[test]
fn spend_accumulates_and_the_file_keeps_its_keys() {
    let dir = tempfile::tempdir().unwrap();
    let p = path(&dir);
    let (file, _) = BudgetFile::open(&p, &own(Some(10_000), Some(5.0), None), T0).unwrap();
    for (t, c) in [(100, 0.25), (250, 0.5), (0, 0.0), (650, 1.25)] {
        file.spend(t, c).unwrap();
    }
    // A cost that is not a finite amount above zero adds nothing.
    for c in [-1.0, f64::NAN, f64::INFINITY] {
        file.spend(0, c).unwrap();
    }
    let l = file.read().unwrap();
    assert_eq!((l.tokens_used, l.cost_usd), (1000, 2.0));
    let v = on_disk(&p);
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut want = KEYS.to_vec();
    want.sort_unstable();
    assert_eq!(keys, want);
    assert_eq!(v["tokensUsed"], 1000);
    assert_eq!(v["deadlineMs"], Value::Null);
    // The lock file stays; its lock does not.
    let lock = std::fs::File::open(dir.path().join("job/budget.json.lock")).unwrap();
    assert!(lock.try_lock().is_ok(), "the lock is released");
    let left: Vec<_> = std::fs::read_dir(dir.path().join("job")).unwrap().flatten().collect();
    assert_eq!(left.len(), 2, "nothing else is left beside the file: {left:?}");
}

#[test]
fn the_first_creator_wins() {
    let dir = tempfile::tempdir().unwrap();
    let p = path(&dir);
    BudgetFile::open(&p, &own(Some(100), Some(1.0), Some(10)), T0).unwrap();
    let (file, b) = BudgetFile::open(&p, &own(Some(5000), Some(9.0), Some(900)), T0).unwrap();
    assert_eq!(b, own(Some(100), Some(1.0), Some(10)), "the first one's limits");
    let l = file.read().unwrap();
    assert_eq!((l.max_tokens, l.deadline_ms), (Some(100), Some(T0 + 10_000)));
}

/// What `open` makes of each text found at the path; the error names it.
#[test]
fn hostile_files_are_errors_and_never_panic() {
    let ok = |extra: Value| {
        let mut v = json!({"version": 1, "maxTokens": 10, "tokensUsed": 0, "costUsd": 0.0});
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v.to_string()
    };
    let table: Vec<(&str, String)> = vec![
        ("empty file", String::new()),
        ("whitespace", " \n".into()),
        ("not JSON", "max tokens: 10".into()),
        ("truncated", "{\"version\": 1, \"maxTok".into()),
        ("array", "[1, 2]".into()),
        ("string", "\"budget\"".into()),
        ("null", "null".into()),
        ("no version", "{\"maxTokens\": 10}".into()),
        ("unknown key", ok(json!({"maxTokenz": 5}))),
        ("long unknown key", ok(json!({"k".repeat(5000): 1}))),
        ("wrong version", ok(json!({"version": 2}))),
        ("version as text", ok(json!({"version": "1"}))),
        ("negative cost", ok(json!({"costUsd": -0.5}))),
        ("negative cost limit", ok(json!({"maxCostUsd": -1}))),
        ("overflowing cost", "{\"version\": 1, \"costUsd\": 1e999}".into()),
        ("cost as text", ok(json!({"costUsd": "0.5"}))),
        ("tokens as text", ok(json!({"maxTokens": "10"}))),
        ("negative tokens", ok(json!({"tokensUsed": -3}))),
        ("fractional tokens", ok(json!({"maxTokens": 1.5}))),
        ("tokens as object", ok(json!({"maxTokens": {"n": 1}}))),
        ("deadline as text", ok(json!({"deadlineMs": "soon"}))),
        ("usage flag as text", ok(json!({"requireUsage": "yes"}))),
        ("two documents", format!("{} {}", ok(json!({})), ok(json!({})))),
    ];
    for (name, text) in &table {
        assert!(Ledger::parse(text).is_err(), "{name}: parsed");
        let dir = tempfile::tempdir().unwrap();
        let p = path(&dir);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        let err = BudgetFile::open(&p, &Budgets::default(), T0).unwrap_err();
        assert!(matches!(err, BudgetFileError::Invalid(..)), "{name}: {err}");
        assert!(err.to_string().contains(&p.display().to_string()), "{name}: {err}");
    }

    // A file that turns hostile after it was opened.
    let dir = tempfile::tempdir().unwrap();
    let p = path(&dir);
    let (file, _) = BudgetFile::open(&p, &own(Some(10), None, None), T0).unwrap();
    for (name, text) in &table {
        std::fs::write(&p, text).unwrap();
        assert!(file.read().is_err(), "{name}");
        assert!(file.spend(1, 0.0).is_err(), "{name}: spent into a bad file");
    }

    // Size: at the limit it is read, one byte over it is refused.
    let body = ok(json!({}));
    let pad = |n: u64| body.clone() + &" ".repeat(n as usize - body.len());
    std::fs::write(&p, pad(MAX_BYTES)).unwrap();
    assert!(file.read().is_ok());
    std::fs::write(&p, pad(MAX_BYTES + 1)).unwrap();
    let err = file.read().unwrap_err().to_string();
    assert!(err.contains("byte limit"), "{err}");

    // A file that disappeared.
    std::fs::remove_file(&p).unwrap();
    assert!(matches!(file.read(), Err(BudgetFileError::Io(..))));
}

#[test]
fn a_valid_file_with_absent_and_null_keys_parses() {
    let l = Ledger::parse("{\"version\": 1}").unwrap();
    assert_eq!(l, Ledger::default());
    let text = json!({"version": 1, "maxTokens": null, "maxCostUsd": 2.5, "deadlineMs": -5,
        "requireUsage": true, "tokensUsed": 7, "costUsd": 0});
    let l = Ledger::parse(&text.to_string()).unwrap();
    assert_eq!(l.max_cost_usd, Some(2.5));
    assert_eq!((l.deadline_ms, l.require_usage, l.tokens_used), (Some(-5), true, 7));
}

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        any::<f64>().prop_map(|f| serde_json::Number::from_f64(f).map_or(Value::Null, Value::from)),
        ".{0,12}".prop_map(Value::from),
    ];
    leaf.prop_recursive(2, 8, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..3).prop_map(Value::from),
            prop::collection::btree_map(".{0,6}", inner, 0..3)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

/// Objects over the file's keys (and now and then another), with any value.
fn ledger_like() -> impl Strategy<Value = String> {
    let key = prop_oneof![9 => prop::sample::select(KEYS.to_vec()).prop_map(str::to_owned),
        1 => ".{0,8}"];
    prop::collection::btree_map(key, json_value(), 0..8)
        .prop_map(|m| Value::Object(m.into_iter().collect()).to_string())
}

fn ledger() -> impl Strategy<Value = Ledger> {
    (
        prop::option::of(any::<u64>()),
        prop::option::of(0.0f64..1e6),
        prop::option::of(any::<i64>()),
        any::<bool>(),
        any::<u64>(),
        0.0f64..1e6,
    )
        .prop_map(|(t, c, d, r, u, s)| Ledger {
            max_tokens: t,
            max_cost_usd: c,
            deadline_ms: d,
            require_usage: r,
            tokens_used: u,
            cost_usd: s,
        })
}

fn budgets() -> impl Strategy<Value = Budgets> {
    (
        prop::option::of(any::<u64>()),
        prop::option::of(0.0f64..1e6),
        prop::option::of(any::<u64>().prop_map(Duration::from_millis)),
        any::<bool>(),
    )
        .prop_map(|(t, c, d, r)| Budgets {
            max_tokens: t,
            max_cost_usd: c,
            max_duration: d,
            require_usage: r,
        })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        rng_seed: RngSeed::Fixed(0x0b0d_9e7f),
        ..ProptestConfig::default()
    })]

    #[test]
    fn parse_never_panics_on_any_text(text in ".{0,200}") {
        let _ = Ledger::parse(&text);
    }

    #[test]
    fn parse_never_panics_on_ledger_like_json(text in ledger_like()) {
        if let Ok(l) = Ledger::parse(&text) {
            prop_assert!(l.cost_usd.is_finite() && l.cost_usd >= 0.0);
            prop_assert!(l.max_cost_usd.is_none_or(|c| c.is_finite() && c >= 0.0));
        }
    }

    #[test]
    fn remaining_never_exceeds_the_file_or_the_command(
        l in ledger(), mine in budgets(), now in any::<i64>()
    ) {
        let r = l.remaining(&mine, now);
        let file_tokens = l.max_tokens.map(|m| m.saturating_sub(l.tokens_used));
        let file_cost = l.max_cost_usd.map(|m| (m - l.cost_usd).max(0.0));
        let file_ms = l.deadline_ms.map(|d| d.saturating_sub(now).max(0) as u128);
        prop_assert_eq!(r.max_tokens.is_some(), file_tokens.is_some() || mine.max_tokens.is_some());
        prop_assert_eq!(r.max_cost_usd.is_some(), file_cost.is_some() || mine.max_cost_usd.is_some());
        prop_assert_eq!(r.max_duration.is_some(), file_ms.is_some() || mine.max_duration.is_some());
        if let Some(t) = r.max_tokens {
            prop_assert!(file_tokens.is_none_or(|f| t <= f));
            prop_assert!(mine.max_tokens.is_none_or(|m| t <= m));
        }
        if let Some(c) = r.max_cost_usd {
            prop_assert!(c >= 0.0);
            prop_assert!(file_cost.is_none_or(|f| c <= f));
            prop_assert!(mine.max_cost_usd.is_none_or(|m| c <= m));
        }
        if let Some(d) = r.max_duration {
            prop_assert!(file_ms.is_none_or(|f| d.as_millis() <= f));
            prop_assert!(mine.max_duration.is_none_or(|m| d <= m));
        }
        prop_assert_eq!(r.require_usage, l.require_usage || mine.require_usage);
    }
}

// --- The guard on its own ---

fn usage(tokens: u64) -> Usage {
    Usage {
        input_tokens: Num::from(tokens),
        output_tokens: Num::from(0u32),
        cache_read_input_tokens: Num::from(0u32),
        cache_creation_input_tokens: Num::from(0u32),
        extra: Default::default(),
    }
}

#[test]
fn replies_on_the_meter_trip_the_limits() {
    let g = BudgetGuard::new(own(Some(1000), None, None), CancelToken::new());
    let m = g.meter();
    m.add_reply(Some(400), Some(100), None);
    g.check();
    assert!(g.stopped().is_none());
    m.add_reply(Some(400), Some(100), Some(0.5));
    g.check();
    assert_eq!(g.stopped(), Some(StopReason::Tokens { limit: 1000, used: 1000 }));
    assert!(g.stop().is_cancelled() && m.exhausted());
    assert_eq!((g.tokens(), g.cost_usd(), m.replies()), (1000, 0.5, 2));

    let g = BudgetGuard::new(own(None, Some(1.0), None), CancelToken::new());
    g.meter().add_reply(Some(1), None, Some(0.75));
    g.check();
    assert!(g.stopped().is_none());
    g.meter().add_reply(None, Some(1), Some(0.25));
    g.check();
    assert_eq!(g.stopped(), Some(StopReason::Cost { limit: 1.0, spent: 1.0 }));
    assert!(g.meter().cost_exhausted() && g.meter().has_cost_limit());

    // Results recorded without the meter count too; the larger count wins.
    let g = BudgetGuard::new(own(Some(100), Some(1.0), None), CancelToken::new());
    g.record(&BatchMeta { cost_usd: Some(0.5), usage: Some(usage(60)), ..Default::default() });
    g.check();
    assert!(g.stopped().is_none());
    g.record(&BatchMeta { cost_usd: Some(f64::NAN), usage: Some(usage(60)), ..Default::default() });
    g.check();
    assert_eq!(g.stopped(), Some(StopReason::Tokens { limit: 100, used: 120 }));
    assert_eq!(g.cost_usd(), 0.5);
}

#[test]
fn the_first_reason_is_kept() {
    let g = BudgetGuard::new(own(Some(10), Some(1.0), None), CancelToken::new());
    g.failed(&InvestigateError::QuotaExhausted("empty".into()));
    g.meter().add_reply(Some(50), None, Some(5.0));
    g.check();
    g.quota("again");
    let why = g.stopped().unwrap();
    assert_eq!(why, StopReason::Quota("empty".into()));
    assert_eq!((why.quota(), why.is_budget()), (Some("empty"), false));

    // One check that finds two limits spent names the cost.
    let g = BudgetGuard::new(own(Some(10), Some(1.0), None), CancelToken::new());
    g.meter().add_reply(Some(50), None, Some(5.0));
    g.failed(&InvestigateError::Failed("boom".into()));
    assert_eq!(g.stopped(), Some(StopReason::Cost { limit: 1.0, spent: 5.0 }));
    assert!(g.stopped().unwrap().is_budget());
}

#[test]
fn require_usage_needs_a_token_limit_and_a_reply_without_usage() {
    let with = |b: Budgets, input: Option<u64>| {
        let g = BudgetGuard::new(b, CancelToken::new());
        g.meter().add_reply(input, None, None);
        g.check();
        g.stopped()
    };
    let strict = Budgets { require_usage: true, ..own(Some(1000), None, None) };
    assert_eq!(with(strict, None), Some(StopReason::UsageUnreported));
    assert_eq!(with(strict, Some(5)), None, "the reply reported usage");
    let no_limit = Budgets { require_usage: true, ..own(None, Some(5.0), Some(60)) };
    assert_eq!(with(no_limit, None), None, "no token limit to enforce");
    assert_eq!(with(own(Some(1000), None, None), None), None, "not required");
    assert!(StopReason::UsageUnreported.to_string().contains("reported no token usage"));
}

#[tokio::test]
async fn drive_returns_the_work_and_records_the_cancel() {
    // Nothing stops it.
    let g = BudgetGuard::new(Budgets::default(), CancelToken::new());
    assert_eq!(g.drive(async { 7 }).await, 7);
    assert!(g.stopped().is_none() && !g.is_stopped());

    // Cancelled while the work waits on the stop token: the work is still
    // awaited and hands back its output.
    let outside = CancelToken::new();
    let g = BudgetGuard::new(Budgets::default(), outside.clone());
    let stop = g.stop().clone();
    let out = g
        .drive(async {
            outside.cancel();
            stop.cancelled().await;
            "wound down"
        })
        .await;
    assert_eq!(out, "wound down");
    assert_eq!(g.stopped(), Some(StopReason::Cancelled));

    // Cancelled as the last of the work runs.
    let outside = CancelToken::new();
    let g = BudgetGuard::new(Budgets::default(), outside.clone());
    assert_eq!(g.drive(async { outside.cancel() }).await, ());
    assert_eq!(g.stopped(), Some(StopReason::Cancelled));
    assert!(g.is_stopped());

    // Cancelled before the guard exists: stopped from the start.
    let outside = CancelToken::new();
    outside.cancel();
    let g = BudgetGuard::new(own(Some(0), None, None), outside);
    assert!(g.is_stopped());
    assert_eq!(g.stopped(), Some(StopReason::Cancelled), "the cancel comes first");
    assert_eq!(g.drive(async { 3 }).await, 3);
    assert_eq!(g.stopped(), Some(StopReason::Cancelled));
}

#[tokio::test]
async fn drive_stops_at_the_duration_limit() {
    let limit = Duration::from_millis(30);
    let g = BudgetGuard::new(
        Budgets { max_duration: Some(limit), ..Budgets::default() },
        CancelToken::new(),
    );
    let stop = g.stop().clone();
    let out = g
        .drive(async {
            stop.cancelled().await;
            1
        })
        .await;
    assert_eq!(out, 1);
    assert_eq!(g.stopped(), Some(StopReason::Duration { limit }));
    assert!(StopReason::Duration { limit }.to_string().starts_with("Duration limit 0s"));
}
