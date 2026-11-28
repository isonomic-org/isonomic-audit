// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Isonomic Audit output (port of R1's report, export, metrics and PR
//! comment).

pub mod export;
pub mod metrics;
pub mod pr_comment;
pub mod report;
pub mod sarif;

use isonomic_audit_core::types::Severity;

pub use pr_comment::{PrCommentOptions, render_pr_comment};

/// Position in R1's display order: CRITICAL, HIGH, MEDIUM, HIGH_BUG, BUG,
/// LOW (the declaration order).
pub fn severity_rank(s: Severity) -> usize {
    Severity::ALL.iter().position(|x| *x == s).unwrap_or(usize::MAX)
}

/// Cut to `max` characters, ending in an ellipsis, as R1's `truncate`.
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let head: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{}…", head.trim_end())
}
