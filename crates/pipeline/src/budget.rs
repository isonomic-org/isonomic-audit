// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The budget guard (Isonomic change): one owner of a run's token, cost
//! and duration limits and of its cancellation, used by `process`,
//! `revalidate` with its variant passes, and the maturity pass.
//!
//! - The guard hands the investigator one meter and one stop token. The
//!   meter counts every model reply as it arrives, so a session winds
//!   down at the turn that crosses the token or cost limit, whichever
//!   batch it belongs to, and at the first reply without usage when the
//!   token limit requires it.
//! - The first limit crossed, a quota stop or an outside cancel becomes
//!   the run's one [`StopReason`] and cancels the stop token: no new work
//!   starts and work in flight is cancelled. Later reasons are ignored.
//! - [`BudgetGuard::drive`] runs the work to its end, watching the
//!   duration limit and the outside cancel. The caller then closes its
//!   run with the stats it has, whatever stopped it.
//! - A limit of zero is spent before the run starts.
//! - What a run spent reaches the caller's [`SpendTally`] when its guard is
//!   dropped, so it is known even when the run ends in an error or is
//!   dropped by a signal.
//!
//! The limits shared between commands live in a file ([`file`]).

pub mod file;

use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use isonomic_audit_core::registry::{BatchMeta, CancelToken, InvestigateError, TokenMeter};

/// Spend limits. Each stops new work once reached and cancels the work in
/// flight. `max_cost_usd` is R1's; the others are Isonomic additions
/// (spec 5.5).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Budgets {
    pub max_cost_usd: Option<f64>,
    /// Input plus output tokens across the run; works before prices exist.
    pub max_tokens: Option<u64>,
    /// Wall-clock limit on the run's model work.
    pub max_duration: Option<Duration>,
    /// With a token limit set, stop the run when a model reply reports no
    /// token usage, since the limit could not be enforced.
    pub require_usage: bool,
}

/// Why a run stopped before its work was done.
#[derive(Clone, Debug, PartialEq)]
pub enum StopReason {
    Cost {
        limit: f64,
        spent: f64,
    },
    Tokens {
        limit: u64,
        used: u64,
    },
    Duration {
        limit: Duration,
    },
    /// A token limit is set and a reply reported no usage.
    UsageUnreported,
    /// The model API's quota ran out; its message.
    Quota(String),
    /// The caller cancelled the run.
    Cancelled,
}

impl StopReason {
    /// A limit of the run's own, as opposed to a quota stop or a cancel.
    pub fn is_budget(&self) -> bool {
        !matches!(self, StopReason::Quota(_) | StopReason::Cancelled)
    }

    /// The quota message, for a quota stop.
    pub fn quota(&self) -> Option<&str> {
        match self {
            StopReason::Quota(m) => Some(m),
            _ => None,
        }
    }
}

impl fmt::Display for StopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StopReason::Cost { limit, spent } => {
                write!(f, "Cost limit ${limit:.2} reached (spent ${spent:.2})")
            }
            StopReason::Tokens { limit, used } => {
                write!(f, "Token limit {limit} reached (used {used})")
            }
            StopReason::Duration { limit } => {
                write!(f, "Duration limit {}s reached", limit.as_secs())
            }
            StopReason::UsageUnreported => f.write_str(
                "The model API reported no token usage, so the token limit cannot be enforced",
            ),
            StopReason::Quota(m) => write!(f, "quota exhausted: {m}"),
            StopReason::Cancelled => f.write_str("cancelled"),
        }
    }
}

/// What the runs given this handle spent, added by each one's guard when
/// it is dropped, however the run ended. Clones share one tally.
#[derive(Clone, Debug, Default)]
pub struct SpendTally(Arc<Mutex<(u64, f64)>>);

impl SpendTally {
    /// Tokens and cost so far.
    pub fn get(&self) -> (u64, f64) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn add(&self, tokens: u64, cost_usd: f64) {
        let mut t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        t.0 = t.0.saturating_add(tokens);
        if cost_usd.is_finite() && cost_usd > 0.0 {
            t.1 += cost_usd;
        }
    }
}

#[derive(Default)]
struct Spent {
    /// From the results handed to [`BudgetGuard::record`].
    cost_usd: f64,
    tokens: u64,
    reason: Option<StopReason>,
}

pub struct BudgetGuard {
    budgets: Budgets,
    meter: TokenMeter,
    stop: CancelToken,
    outside: CancelToken,
    spent: Mutex<Spent>,
    report: Option<SpendTally>,
}

impl BudgetGuard {
    /// A guard over `budgets`. `outside` is the caller's cancel; it is
    /// watched by [`BudgetGuard::drive`] and never cancelled from here.
    pub fn new(budgets: Budgets, outside: CancelToken) -> Self {
        let guard = BudgetGuard {
            budgets,
            meter: TokenMeter::with_budget(
                budgets.max_tokens,
                budgets.max_cost_usd,
                budgets.require_usage,
            ),
            stop: CancelToken::new(),
            outside,
            spent: Mutex::new(Spent::default()),
            report: None,
        };
        if guard.outside.is_cancelled() {
            guard.trip(StopReason::Cancelled);
        } else if let Some(limit) = budgets.max_duration.filter(Duration::is_zero) {
            guard.trip(StopReason::Duration { limit });
        } else {
            guard.check();
        }
        guard
    }

    /// Adds what this guard's run spent to `spend` when the guard is
    /// dropped.
    #[must_use]
    pub fn reporting(mut self, spend: SpendTally) -> Self {
        self.report = Some(spend);
        self
    }

    /// The run's meter, for the investigator to add each reply to.
    pub fn meter(&self) -> TokenMeter {
        self.meter.clone()
    }

    /// Cancelled once the run is stopped, for whatever reason.
    pub fn stop(&self) -> &CancelToken {
        &self.stop
    }

    pub fn is_stopped(&self) -> bool {
        self.stop.is_cancelled()
    }

    /// What stopped the run, if anything has.
    pub fn stopped(&self) -> Option<StopReason> {
        self.lock().reason.clone()
    }

    /// Tokens used: the meter's count, or the results' when that is more
    /// (an investigator that does not feed the meter).
    pub fn tokens(&self) -> u64 {
        self.meter.total().max(self.lock().tokens)
    }

    /// Cost so far, counted the same way.
    pub fn cost_usd(&self) -> f64 {
        self.meter.cost_usd().max(self.lock().cost_usd)
    }

    /// Adds one finished invocation's cost and tokens. Does not check the
    /// limits; [`BudgetGuard::check`] does.
    pub fn record(&self, meta: &BatchMeta) {
        let mut s = self.lock();
        if let Some(c) = meta.cost_usd.filter(|c| c.is_finite() && *c > 0.0) {
            s.cost_usd += c;
        }
        if let Some(u) = &meta.usage {
            let n = u.input_tokens.get() + u.output_tokens.get();
            if n.is_finite() && n > 0.0 {
                s.tokens = s.tokens.saturating_add(n as u64);
            }
        }
    }

    /// Stops the run if a limit is spent. Run after every invocation,
    /// failed or not.
    pub fn check(&self) {
        let b = self.budgets;
        let (cost, tokens) = (self.cost_usd(), self.tokens());
        if let Some(limit) = b.max_cost_usd
            && cost >= limit
        {
            self.trip(StopReason::Cost { limit, spent: cost });
        } else if let Some(limit) = b.max_tokens
            && tokens >= limit
        {
            self.trip(StopReason::Tokens { limit, used: tokens });
        } else if self.meter.usage_missing() {
            self.trip(StopReason::UsageUnreported);
        }
    }

    /// A quota stop: the first one is the run's stop reason.
    pub fn quota(&self, message: &str) {
        self.trip(StopReason::Quota(message.to_owned()));
    }

    /// What an invocation's failure means for the run: a quota stop stops
    /// it, and what the failed invocation spent may have crossed a limit.
    pub fn failed(&self, err: &InvestigateError) {
        if let InvestigateError::QuotaExhausted(m) = err {
            self.quota(m);
        }
        self.check();
    }

    /// Runs `work` to its end. The duration limit and the outside cancel
    /// stop the run; the work is still awaited, so that it can hand back
    /// what it holds and report what it did.
    pub async fn drive<F: Future>(&self, work: F) -> F::Output {
        tokio::pin!(work);
        let deadline = self.budgets.max_duration.map(|d| tokio::time::Instant::now() + d);
        let (mut cancelled, mut timed_out) = (false, deadline.is_none());
        loop {
            tokio::select! {
                out = &mut work => {
                    // A cancel given while the last of the work ran.
                    if self.outside.is_cancelled() {
                        self.trip(StopReason::Cancelled);
                    }
                    return out;
                }
                () = self.outside.cancelled(), if !cancelled => {
                    cancelled = true;
                    self.trip(StopReason::Cancelled);
                }
                () = tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)), if !timed_out => {
                    timed_out = true;
                    if let Some(limit) = self.budgets.max_duration {
                        self.trip(StopReason::Duration { limit });
                    }
                }
            }
        }
    }

    fn trip(&self, reason: StopReason) {
        self.lock().reason.get_or_insert(reason);
        self.stop.cancel();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Spent> {
        self.spent.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        if let Some(spend) = self.report.take() {
            spend.add(self.tokens(), self.cost_usd());
        }
    }
}
