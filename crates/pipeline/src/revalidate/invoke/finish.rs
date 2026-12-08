// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Closing a revalidation run: its stats, the closing line and the outcome.

use isonomic_audit_core::types::{RunPhase, RunStats};
use isonomic_audit_core::{Num, StoreError};

use super::super::{RevalidateOutcome, progress};
use super::Run;
use crate::process::{ProgressType, emit};

impl Run<'_> {
    pub(in crate::revalidate) fn finish(self) -> Result<RevalidateOutcome, StoreError> {
        let stopped = self.guard.stopped();
        let total_tokens = self.guard.tokens();
        let s = self.state.into_inner().unwrap_or_else(|e| e.into_inner());
        // What failed and cancelled invocations spent is on the meter only.
        let cost_usd = self.guard.cost_usd().max(s.cost_usd);
        let n = |v: usize| Some(Num::from(v));
        let stats = RunStats {
            findings_revalidated: n(s.revalidated),
            true_positives: n(s.tp),
            false_positives: n(s.fp),
            fixed: n(s.fixed),
            uncertain: n(s.uncertain),
            duplicates: n(s.duplicates),
            total_cost_usd: Some(Num(cost_usd)),
            ..Default::default()
        };
        self.o.store.complete_run(&self.o.project_id, self.run_id, RunPhase::Done, Some(&stats))?;
        let rejected = s.dupe_rejected.len();
        let message = match stopped.as_ref().and_then(|r| r.quota()) {
            Some(_) => format!(
                "Revalidation stopped: Isonomic AI API quota exhausted ({} verdicts before stop)",
                s.revalidated
            ),
            None => format!(
                "Revalidation complete: {}/{} findings — TP: {}, FP: {}, Fixed: {}, Uncertain: {}, Dupe: {}{}{}",
                s.revalidated,
                s.requested,
                s.tp,
                s.fp,
                s.fixed,
                s.uncertain,
                s.duplicates,
                if rejected > 0 { format!(", {rejected} DUPE rejected") } else { String::new() },
                if s.unresolved.is_empty() {
                    String::new()
                } else {
                    format!(", {} UNRESOLVED", s.unresolved.len())
                }
            ),
        };
        let message = match s.variants {
            [0, ..] => message,
            [n, found, ..] => {
                format!("{message}; {n} variant pass(es), {found} variant finding(s)")
            }
        };
        emit(&self.o.on_progress, progress(ProgressType::AllComplete, message, None, 0));
        Ok(RevalidateOutcome {
            run_id: self.run_id.to_owned(),
            revalidated: s.revalidated,
            true_positives: s.tp,
            false_positives: s.fp,
            fixed: s.fixed,
            uncertain: s.uncertain,
            duplicates: s.duplicates,
            duplicates_rejected: rejected,
            requested: s.requested,
            unresolved: s.unresolved,
            stopped,
            total_cost_usd: cost_usd,
            total_tokens,
            variant_passes: s.variants[0],
            variant_findings: s.variants[1],
            variant_root_causes_skipped: s.variants[2],
            variant_errors: s.variants[3],
            warnings: s.notes,
        })
    }
}
