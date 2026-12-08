// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `--budget-file` on `process` and `revalidate` (Isonomic change): one
//! budget across the commands of a job. The first command creates the
//! file from its own limits, each later one runs under what is left, and
//! every one adds what it spent (`isonomic_audit_pipeline::budget::file`).
//!
//! What a run spent is added however it ended: done, stopped, failed with
//! an error or ended by a signal. When the file cannot be updated, the
//! command still reports its run, warns, and exits 1 where it would have
//! exited 0: the file no longer shows what is left.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Result;
use isonomic_audit_pipeline::{BudgetFile, Budgets, SpendTally, StopReason};

use crate::style::{DIM, RESET, YELLOW};
use crate::workspace::Workspace;

/// Set once this process failed to add its spend to a budget file.
static NOT_RECORDED: AtomicBool = AtomicBool::new(false);

/// A command's exit code, made 1 from 0 when its spend is not in the file.
pub fn exit_code(code: i32) -> i32 {
    if code == 0 && NOT_RECORDED.load(Ordering::SeqCst) { 1 } else { code }
}

/// The budgets a command runs under and, with `--budget-file`, the file
/// its spend goes to.
pub struct Budget {
    pub budgets: Budgets,
    /// For the run to report what it spent to; read by [`Budget::record`].
    pub spend: SpendTally,
    file: Option<BudgetFile>,
}

/// Opens the budget file when one is named; without one the command's
/// own limits apply unchanged.
pub fn open(ws: &Workspace, path: Option<&str>, own: Budgets) -> Result<Budget> {
    let Some(path) = path else {
        return Ok(Budget { budgets: own, spend: SpendTally::default(), file: None });
    };
    let now = ws.store.clock().now_ms();
    let (file, budgets) = BudgetFile::open(Path::new(path), &own, now)?;
    let d = DIM();
    eprintln!("  {d}Budget file: {}{}", file.path().display(), RESET());
    Ok(Budget { budgets, spend: SpendTally::default(), file: Some(file) })
}

impl Budget {
    /// Adds what the run reported to [`Budget::spend`] to the file, once
    /// the run has ended however it did. A failure is a warning here and
    /// exit 1 at the end ([`exit_code`]), never an error that would hide
    /// the run's report.
    pub fn record(&self) {
        let Some(file) = &self.file else { return };
        let (tokens, cost_usd) = self.spend.get();
        let l = match file.spend(tokens, cost_usd) {
            Ok(l) => l,
            Err(e) => {
                NOT_RECORDED.store(true, Ordering::SeqCst);
                let (y, r) = (YELLOW(), RESET());
                eprintln!(
                    "{y}Warning:{r} {e}; this run's spend ({tokens} tokens, ${cost_usd:.4}) is not in it"
                );
                return;
            }
        };
        let left = match l.max_tokens {
            Some(max) => format!("{} of {max} tokens left", max.saturating_sub(l.tokens_used)),
            None => format!("{} tokens used", l.tokens_used),
        };
        eprintln!("  {}Budget file: {left}{}", DIM(), RESET());
    }
}

/// The line for a run a limit stopped.
pub fn stop_line(why: &StopReason) -> String {
    match why {
        StopReason::Cost { limit, spent } => {
            format!("Stopped at the cost limit: ${spent:.2} of ${limit:.2}")
        }
        StopReason::Tokens { limit, used } => {
            format!("Stopped at the token limit: {used} of {limit} tokens")
        }
        StopReason::Duration { limit } => {
            format!("Stopped at the duration limit ({}s)", limit.as_secs())
        }
        StopReason::UsageUnreported => format!("Stopped: {why}"),
        StopReason::Quota(_) | StopReason::Cancelled => format!("Stopped: {why}"),
    }
}
