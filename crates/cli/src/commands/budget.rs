// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `--budget-file` on `process` and `revalidate` (Isonomic change): one
//! budget across the commands of a job. The first command creates the
//! file from its own limits, each later one runs under what is left, and
//! every one adds what it spent (`isonomic_audit_pipeline::budget::file`).

use std::path::Path;

use anyhow::Result;
use isonomic_audit_pipeline::{BudgetFile, Budgets, StopReason};

use crate::style::{DIM, RESET};
use crate::workspace::Workspace;

/// The budgets a command runs under and, with `--budget-file`, the file
/// its spend goes to.
pub struct Budget {
    pub budgets: Budgets,
    file: Option<BudgetFile>,
}

/// Opens the budget file when one is named; without one the command's
/// own limits apply unchanged.
pub fn open(ws: &Workspace, path: Option<&str>, own: Budgets) -> Result<Budget> {
    let Some(path) = path else { return Ok(Budget { budgets: own, file: None }) };
    let now = ws.store.clock().now_ms();
    let (file, budgets) = BudgetFile::open(Path::new(path), &own, now)?;
    let d = DIM();
    eprintln!("  {d}Budget file: {}{}", file.path().display(), RESET());
    Ok(Budget { budgets, file: Some(file) })
}

impl Budget {
    /// Adds what the command spent to the file.
    pub fn spend(&self, tokens: u64, cost_usd: f64) -> Result<()> {
        let Some(file) = &self.file else { return Ok(()) };
        let l = file.spend(tokens, cost_usd)?;
        let left = match l.max_tokens {
            Some(max) => format!("{} of {max} tokens left", max.saturating_sub(l.tokens_used)),
            None => format!("{} tokens used", l.tokens_used),
        };
        eprintln!("  {}Budget file: {left}{}", DIM(), RESET());
        Ok(())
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
