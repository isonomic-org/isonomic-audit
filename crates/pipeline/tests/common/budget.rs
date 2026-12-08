// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A planned investigator for the budget conformance tests: one of its
//! methods follows a list of acts (spend, wait for the stop, quota), the
//! others answer with no spend. It records every call it receives and
//! whether the run's stop token was already cancelled when it arrived,
//! and keeps the total of what it spent.

use std::sync::Mutex;

use async_trait::async_trait;
use isonomic_audit_core::registry::{
    AssessOutput, AssessParams, BatchMeta, CancelToken, InvestigateError, InvestigateOutput,
    InvestigateParams, Investigator, RevalidateOutput, RevalidateParams, RevalidateVerdict,
    TokenMeter,
};
use isonomic_audit_core::types::{FileRecord, FileStatus, Finding, Verdict};
use serde_json::json;

use super::{Fixture, empty_results, usage};

/// The method that follows the plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hook {
    Investigate,
    Revalidate,
    /// The acts are the turns of the one assessment call.
    Assess,
}

/// What a planned wait ends with once the stop token is cancelled.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum After {
    Cancelled,
    /// A late reply arrives with this spend and the call succeeds.
    Spend(u64, f64),
    Quota,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Act {
    /// One reply: tokens and cost, on the meter and in the result.
    Spend(u64, f64),
    /// Waits for the stop token, cancelling the outside token first when
    /// `outside` is set.
    Wait { outside: bool, then: After },
    /// The quota runs out.
    Quota,
}

pub const QUOTA: &str = "quota gone for the week";

/// One call the investigator received.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Call {
    pub hook: Hook,
    /// The stop token was already cancelled when the call arrived.
    pub after_stop: bool,
}

pub struct Planned {
    on: Hook,
    acts: Vec<Act>,
    outside: CancelToken,
    pub calls: Mutex<Vec<Call>>,
    spent: Mutex<(u64, f64)>,
}

impl Planned {
    pub fn new(on: Hook, acts: Vec<Act>, outside: CancelToken) -> Self {
        Planned { on, acts, outside, calls: Mutex::default(), spent: Mutex::default() }
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    /// Calls to the planned method.
    pub fn planned_calls(&self) -> usize {
        self.calls().iter().filter(|c| c.hook == self.on).count()
    }

    /// Tokens and cost spent, every call and turn together.
    pub fn spent(&self) -> (u64, f64) {
        *self.spent.lock().unwrap()
    }

    /// Records the call; the act it follows when `hook` is the planned one.
    fn arrive(&self, hook: Hook, stop: &CancelToken) -> Option<usize> {
        let mut calls = self.calls.lock().unwrap();
        calls.push(Call { hook, after_stop: stop.is_cancelled() });
        (hook == self.on).then(|| calls.iter().filter(|c| c.hook == hook).count() - 1)
    }

    fn spend(&self, meter: &TokenMeter, tokens: u64, cost: f64) -> BatchMeta {
        meter.add_reply(Some(tokens), Some(0), (cost > 0.0).then_some(cost));
        let mut s = self.spent.lock().unwrap();
        s.0 += tokens;
        s.1 += cost;
        meta(tokens, cost)
    }

    /// Plays one act. `Ok`: the meta of the reply it ended with.
    async fn play(
        &self,
        act: Act,
        stop: &CancelToken,
        meter: &TokenMeter,
    ) -> Result<BatchMeta, InvestigateError> {
        match act {
            Act::Spend(t, c) => Ok(self.spend(meter, t, c)),
            Act::Quota => Err(InvestigateError::QuotaExhausted(QUOTA.into())),
            Act::Wait { outside, then } => {
                if outside {
                    self.outside.cancel();
                }
                stop.cancelled().await;
                match then {
                    After::Cancelled => Err(InvestigateError::Cancelled),
                    After::Quota => Err(InvestigateError::QuotaExhausted(QUOTA.into())),
                    After::Spend(t, c) => Ok(self.spend(meter, t, c)),
                }
            }
        }
    }

    fn act(&self, i: usize) -> Result<Act, InvestigateError> {
        self.acts.get(i).copied().ok_or_else(|| InvestigateError::Failed("no act left".into()))
    }
}

pub fn meta(tokens: u64, cost: f64) -> BatchMeta {
    BatchMeta {
        duration_ms: 1.0,
        cost_usd: (cost > 0.0).then_some(cost),
        usage: Some(usage(tokens, 0, 0, 0)),
        ..Default::default()
    }
}

/// A true-positive verdict for every finding of the batch.
fn confirmed(batch: &[FileRecord], meta: BatchMeta) -> RevalidateOutput {
    let verdicts = batch
        .iter()
        .flat_map(|rec| {
            rec.findings.iter().map(|f| RevalidateVerdict {
                finding_id: None,
                file_path: Some(rec.file_path.clone()),
                title: Some(f.title.clone()),
                verdict: Verdict::TruePositive,
                reasoning: "confirmed".to_owned(),
                adjusted_severity: None,
                duplicate_of: None,
            })
        })
        .collect();
    RevalidateOutput { verdicts, meta, ..Default::default() }
}

fn assessment(limit: Option<&str>) -> AssessOutput {
    let text = super::maturity::fenced(&super::maturity::full_answer());
    AssessOutput { text, meta: BatchMeta::default(), limit: limit.map(str::to_owned) }
}

#[async_trait]
impl Investigator for Planned {
    fn agent_type(&self) -> &str {
        "planned"
    }

    async fn investigate(
        &self,
        p: InvestigateParams<'_>,
    ) -> Result<InvestigateOutput, InvestigateError> {
        let Some(i) = self.arrive(Hook::Investigate, &p.cancel) else {
            return Ok(empty_results(p.batch, BatchMeta::default()));
        };
        let meta = self.play(self.act(i)?, &p.cancel, &p.tokens).await?;
        Ok(empty_results(p.batch, meta))
    }

    async fn revalidate(
        &self,
        p: RevalidateParams<'_>,
    ) -> Result<RevalidateOutput, InvestigateError> {
        let Some(i) = self.arrive(Hook::Revalidate, &p.cancel) else {
            return Ok(confirmed(p.batch, BatchMeta::default()));
        };
        let meta = self.play(self.act(i)?, &p.cancel, &p.tokens).await?;
        Ok(confirmed(p.batch, meta))
    }

    async fn assess(&self, p: AssessParams<'_>) -> Result<Option<AssessOutput>, InvestigateError> {
        if self.arrive(Hook::Assess, &p.cancel).is_none() {
            return Ok(None);
        }
        for act in self.acts.clone() {
            let m = self.play(act, &p.cancel, &p.tokens).await?;
            let (t, c) = (m.usage.map(|u| u.input_tokens.get() as u64).unwrap_or(0), m.cost_usd);
            p.spend.add(t, 0, c);
            if matches!(act, Act::Wait { .. }) {
                return Ok(Some(assessment(None)));
            }
            // The pass winds down to its final answer at a spent limit.
            if p.tokens.exhausted() {
                return Ok(Some(assessment(Some("token budget"))));
            }
            if p.tokens.cost_exhausted() {
                return Ok(Some(assessment(Some("cost budget"))));
            }
        }
        Ok(Some(assessment(None)))
    }
}

pub fn finding(title: &str) -> Finding {
    serde_json::from_value(json!({"severity": "HIGH", "vulnSlug": "auth-bypass", "title": title,
        "description": format!("desc for {title}"), "lineNumbers": [1], "recommendation": "x",
        "confidence": "high"}))
    .unwrap()
}

/// Analyzed records with one finding each, ready for `revalidate`.
pub fn with_findings(fx: &Fixture, paths: &[&str]) {
    for p in paths {
        let mut r = fx.pending(p);
        r.status = FileStatus::Analyzed;
        r.findings = vec![finding(&format!("bug in {p}"))];
        fx.write(&r);
    }
}
