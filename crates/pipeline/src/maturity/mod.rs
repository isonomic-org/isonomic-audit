// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The readiness report (`report --maturity`, from C6's code maturity
//! assessment): for a Solidity project, C6's nine categories filled in
//! from the store and one model pass. A document for the external
//! auditors, run by hand; never a gate.
//!
//! - The facts are deterministic: findings by severity, verdict and slug,
//!   the runs, the matchers, analyzers and lenses that ran, the entry
//!   points `sol_entry_points` lists, and the tests, CI workflows and
//!   documents in the checkout ([`facts`]).
//! - One pass of the investigator, with its read-only tools, rates each
//!   category on C6's scale with a justification, evidence and gaps. The
//!   facts go into its prompt capped; its answer is capped and checked
//!   against the categories and the scale, keeping what is usable
//!   (`isonomic_audit_agent::parse::maturity`).
//! - The pass runs under the budgets: the token and cost limits wind it
//!   down to its final answer, the duration limit and the cancel stop it.
//!   A limit already spent stops it before it starts. What it spent is
//!   reported however it ended, and is not recorded in the store's records
//!   or runs. With a cost limit and no price from the API, the report says
//!   the limit could not be enforced.
//! - When the pass gives no usable answer the facts are still reported,
//!   with why; an answer that could not be read is the only thing written
//!   under the project's data: a dump in its debug directory, at most
//!   [`MAX_DUMP_BYTES`] of it.

pub mod facts;
pub mod render;

use std::path::PathBuf;
use std::sync::Arc;

use isonomic_audit_agent::parse::maturity::{MaturityAnswer, parse_maturity};
use isonomic_audit_agent::prompt::PROMPT_VERSION;
use isonomic_audit_agent::prompt::maturity::maturity_prompt;
use isonomic_audit_core::registry::{
    AgentProgress, AssessParams, CancelToken, InvestigateError, Investigator, Spend, TokenMeter,
};
use isonomic_audit_core::{Store, StoreError};
use isonomic_audit_scanner::tech::read_tech_json;
use serde_json::{Map, Value};

pub use facts::Facts;

use crate::Budgets;

/// The tag a project needs.
pub const SOLIDITY_TAG: &str = "solidity";

pub struct MaturityParams {
    pub store: Arc<Store>,
    pub project_id: String,
    pub investigator: Arc<dyn Investigator>,
    pub model: String,
    pub config: Map<String, Value>,
    pub root_override: Option<PathBuf>,
    pub budgets: Budgets,
    pub cancel: CancelToken,
    /// Parses Solidity for the entry points in a process of its own.
    pub sol_worker: Option<PathBuf>,
    pub on_progress: Option<Arc<dyn Fn(AgentProgress) + Send + Sync>>,
}

/// What became of the model pass.
#[derive(Clone, Debug, PartialEq)]
pub enum PassStatus {
    /// Every category rated.
    Rated,
    /// Some categories rated; the rest are listed unrated.
    Partial,
    /// The answer could not be used.
    Invalid(String),
    /// The pass failed.
    Failed(String),
    /// A budget, a quota or the cancel stopped it before it answered.
    Stopped(String),
}

impl PassStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            PassStatus::Rated => "rated",
            PassStatus::Partial => "partial",
            PassStatus::Invalid(_) => "invalid",
            PassStatus::Failed(_) => "failed",
            PassStatus::Stopped(_) => "stopped",
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            PassStatus::Invalid(r) | PassStatus::Failed(r) | PassStatus::Stopped(r) => Some(r),
            _ => None,
        }
    }

    /// Whether ratings came out of it.
    pub fn rated(&self) -> bool {
        matches!(self, PassStatus::Rated | PassStatus::Partial)
    }
}

/// The model pass as reported.
#[derive(Clone, Debug, PartialEq)]
pub struct Pass {
    pub status: PassStatus,
    pub model: String,
    /// The budget that wound the pass down to its final answer.
    pub limit: Option<String>,
    pub turns: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: Option<f64>,
    pub duration_ms: f64,
    /// A cost limit was set and no reply reported a price.
    pub cost_unenforced: bool,
}

pub struct MaturityOutcome {
    pub facts: Facts,
    pub answer: Option<MaturityAnswer>,
    pub pass: Pass,
    pub prompt_version: &'static str,
}

#[derive(Debug, thiserror::Error)]
pub enum MaturityError {
    #[error(
        "report --maturity is for Solidity projects; project \"{project}\" is tagged {tags} (scan it again if that is wrong)"
    )]
    NotSolidity { project: String, tags: String },
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Why a pass may not start: a budget already spent.
fn spent(b: &Budgets) -> Option<String> {
    if let Some(m) = b.max_tokens.filter(|m| *m == 0) {
        return Some(format!("Token limit {m} reached before the pass"));
    }
    if let Some(m) = b.max_cost_usd.filter(|m| *m <= 0.0) {
        return Some(format!("Cost limit ${m:.2} reached before the pass"));
    }
    if let Some(d) = b.max_duration.filter(|d| d.is_zero()) {
        return Some(format!("Duration limit {}s reached before the pass", d.as_secs()));
    }
    None
}

/// The most of an unreadable answer kept in the debug dump.
pub const MAX_DUMP_BYTES: usize = 256 * 1024;

fn keep_unreadable(store: &Store, project_id: &str, text: &str, why: &str) {
    let Ok(dir) = store.root().debug_dir(project_id) else { return };
    let path = dir.join(format!("maturity-{}.txt", store.clock().now_ms()));
    let kept = isonomic_audit_agent::prompt::cut(text, MAX_DUMP_BYTES);
    let more = if kept.len() < text.len() {
        format!("\n\n(cut at {MAX_DUMP_BYTES} of {} bytes)\n", text.len())
    } else {
        String::new()
    };
    let body = format!("{why}\n\n{kept}{more}");
    let _ = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(path, body));
}

/// The project's tags, when it is a Solidity project.
pub fn solidity_tags(store: &Store, project_id: &str) -> Result<Vec<String>, MaturityError> {
    let tags = read_tech_json(store.root(), project_id).map(|t| t.tags).unwrap_or_default();
    if !tags.iter().any(|t| t == SOLIDITY_TAG) {
        let tags = if tags.is_empty() { "with nothing".to_owned() } else { tags.join(", ") };
        return Err(MaturityError::NotSolidity { project: project_id.to_owned(), tags });
    }
    Ok(tags)
}

/// Builds the readiness report's content.
pub async fn maturity(p: MaturityParams) -> Result<MaturityOutcome, MaturityError> {
    let config = p.store.read_project_config(&p.project_id)?;
    let tags = solidity_tags(&p.store, &p.project_id)?;
    let records = p.store.load_all_file_records(&p.project_id)?;
    let runs = p.store.list_runs(&p.project_id)?;
    let mut facts = facts::from_store(&p.project_id, &tags, &records, &runs);
    let root = p.root_override.clone().unwrap_or_else(|| PathBuf::from(&config.root_path));
    facts::from_checkout(&mut facts, &root, p.sol_worker.as_deref());

    let mut pass = Pass {
        status: PassStatus::Rated,
        model: p.model.clone(),
        limit: None,
        turns: 0,
        input_tokens: 0,
        output_tokens: 0,
        cost_usd: None,
        duration_ms: 0.0,
        cost_unenforced: false,
    };
    let done = |facts, answer, pass| MaturityOutcome {
        facts,
        answer,
        pass,
        prompt_version: PROMPT_VERSION,
    };
    if let Some(why) = spent(&p.budgets) {
        pass.status = PassStatus::Stopped(why);
        return Ok(done(facts, None, pass));
    }
    if p.cancel.is_cancelled() {
        pass.status = PassStatus::Stopped("cancelled".to_owned());
        return Ok(done(facts, None, pass));
    }

    let prompt = maturity_prompt(&render::facts_text(&facts));
    let mut cfg = p.config.clone();
    cfg.insert("promptVersion".into(), Value::String(PROMPT_VERSION.into()));
    let progress = p.on_progress.clone();
    let sink = move |a: AgentProgress| {
        if let Some(f) = &progress {
            f(a);
        }
    };
    let spend = Spend::new();
    let fut = p.investigator.assess(AssessParams {
        project_root: root,
        prompt,
        config: cfg,
        cancel: p.cancel.clone(),
        project_id: p.project_id.clone(),
        on_progress: &sink,
        tokens: TokenMeter::with_limit(p.budgets.max_tokens),
        max_cost_usd: p.budgets.max_cost_usd,
        spend: spend.clone(),
    });
    let started = std::time::Instant::now();
    let res = match p.budgets.max_duration {
        Some(d) => tokio::select! {
            r = fut => Ok(r),
            () = tokio::time::sleep(d) => {
                p.cancel.cancel();
                Err(format!("Duration limit {}s reached", d.as_secs()))
            }
        },
        None => Ok(fut.await),
    };
    // What the pass spent, however it ended.
    let used = spend.totals();
    pass.turns = used.turns;
    pass.input_tokens = used.input_tokens;
    pass.output_tokens = used.output_tokens;
    pass.cost_usd = used.cost_usd;
    pass.duration_ms = started.elapsed().as_millis() as f64;
    if p.budgets.max_cost_usd.is_some() && used.turns > 0 && used.cost_usd.is_none() {
        pass.cost_unenforced = true;
    }
    let out = match res {
        Err(why) => {
            pass.status = PassStatus::Stopped(why);
            return Ok(done(facts, None, pass));
        }
        Ok(Ok(Some(out))) => out,
        Ok(Ok(None)) => {
            pass.status = PassStatus::Failed("this investigator has no assessment pass".into());
            return Ok(done(facts, None, pass));
        }
        Ok(Err(e)) => {
            pass.status = match e {
                InvestigateError::Cancelled => PassStatus::Stopped("cancelled".to_owned()),
                InvestigateError::QuotaExhausted(q) => {
                    PassStatus::Stopped(format!("quota exhausted: {q}"))
                }
                InvestigateError::Failed(f) => PassStatus::Failed(f),
            };
            return Ok(done(facts, None, pass));
        }
    };
    // An investigator that does not add to the spend reports in its meta.
    let m = &out.meta;
    if used.turns == 0 {
        pass.turns = m.num_turns.unwrap_or(0.0) as u64;
        if let Some(u) = &m.usage {
            pass.input_tokens = u.input_tokens.get() as u64;
            pass.output_tokens = u.output_tokens.get() as u64;
        }
        pass.cost_usd = m.cost_usd;
        pass.duration_ms = m.duration_ms;
        pass.cost_unenforced = p.budgets.max_cost_usd.is_some() && m.cost_usd.is_none();
    }
    pass.limit = out.limit.clone();
    match parse_maturity(&out.text) {
        Ok(answer) => {
            pass.status =
                if answer.unrated.is_empty() { PassStatus::Rated } else { PassStatus::Partial };
            Ok(done(facts, Some(answer), pass))
        }
        Err(why) => {
            keep_unreadable(&p.store, &p.project_id, &out.text, &why);
            pass.status = PassStatus::Invalid(why);
            Ok(done(facts, None, pass))
        }
    }
}
