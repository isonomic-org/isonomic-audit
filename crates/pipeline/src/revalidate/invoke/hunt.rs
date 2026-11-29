// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! One variant pass (spec 5.10, from C6's variant analysis): the
//! investigator, with the tools it always has, over the pass's target
//! files, under the run's budgets and stop. What it is asked and what is
//! done with its answer are in `../variants.rs`.

use std::path::Path;
use std::sync::atomic::Ordering;

use isonomic_audit_core::registry::{
    AgentProgress, InvestigateError, InvestigateOutput, InvestigateParams,
};
use isonomic_audit_core::types::FileRecord;
use serde_json::{Map, Value};

use super::{Run, lock};
use crate::process::{ProcessProgress, ProgressType, emit};

/// Which count of the variant tally to add to.
#[derive(Clone, Copy)]
pub(in crate::revalidate) enum Tally {
    Passes = 0,
    Findings = 1,
    Skipped = 2,
    Errors = 3,
}

impl Run<'_> {
    /// Runs one variant pass. Its cost and tokens count toward the run's
    /// totals and budgets; a quota stop stops the run, as a revalidation
    /// batch's does.
    pub(in crate::revalidate) async fn hunt(
        &self,
        batch: &[FileRecord],
        prompt_template: String,
        config: Map<String, Value>,
        idx: usize,
    ) -> Result<InvestigateOutput, InvestigateError> {
        let o = self.o;
        let meter = lock(&self.state).meter.clone();
        let total = self.total();
        let sink = |a: AgentProgress| {
            emit(
                &o.on_progress,
                ProcessProgress {
                    kind: ProgressType::AgentProgress,
                    message: a.message.clone(),
                    batch_index: Some(idx),
                    total_batches: Some(total),
                    agent_progress: Some(a),
                },
            )
        };
        let res = o
            .investigator
            .investigate(InvestigateParams {
                batch,
                project_root: self.root.to_path_buf(),
                prompt_template,
                project_info: self.project_info.clone(),
                config,
                cancel: self.stop.clone(),
                project_id: o.project_id.clone(),
                on_progress: &sink,
                tokens: meter,
            })
            .await;
        match &res {
            Ok(out) => self.spend(&out.meta),
            Err(e) => {
                if let InvestigateError::QuotaExhausted(m) = e {
                    let mut s = lock(&self.state);
                    if s.quota.is_none() {
                        s.quota = Some(m.clone());
                        self.stop.cancel();
                    }
                }
                self.check_budgets();
            }
        }
        res
    }

    pub(in crate::revalidate) fn warn(&self, message: String) {
        lock(&self.state).notes.push(message);
    }

    pub(in crate::revalidate) fn tally(&self, which: Tally, n: usize) {
        lock(&self.state).variants[which as usize] += n;
    }

    /// Adds the variant phase's revalidation batches to the total; returns
    /// the index the first of them gets.
    pub(in crate::revalidate) fn add_batches(&self, n: usize) -> usize {
        self.total.fetch_add(n, Ordering::SeqCst)
    }

    pub(in crate::revalidate) fn run_id(&self) -> &str {
        self.run_id
    }

    pub(in crate::revalidate) fn root(&self) -> &Path {
        self.root
    }
}
