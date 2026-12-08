// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Isonomic investigator: R1's agent plugin, with the model reached as
//! a chat API and the loop and tools run here (spec 5.4).
//!
//! Per batch: the investigate prompt, tool turns until the answer or a
//! limit, one final-answer ask on a limit, then as R1: parse, one JSON
//! repair turn if the answer does not parse, up to two field-repair turns
//! for invalid findings, and the refusal follow-up.

mod debug;
mod revalidate;
mod session;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use isonomic_audit_core::Num;
use isonomic_audit_core::clock::{Clock, SystemClock};
use isonomic_audit_core::registry::{
    AgentProgress, AssessOutput, AssessParams, BatchMeta, ContextOutput, ContextParams,
    InvestigateError, InvestigateOutput, InvestigateParams, Investigator, ProgressKind,
    RevalidateOutput, RevalidateParams,
};
use isonomic_audit_core::types::{RefusalReport, Usage};
use isonomic_audit_model::ModelClient;
use serde_json::{Map, Value};

pub use debug::{repair_failure_text, write_parse_failure_debug};
pub use session::{COST_UNKNOWN, Exhausted};

use crate::parse::refusal::parse_refusal_report;
use crate::parse::{
    field_repair_prompt, json_repair_prompt, merge_repaired, parse_investigate_results,
};
use crate::prompt::{REFUSAL_FOLLOWUP_PROMPT, build_investigate_prompt};
use crate::tools::{Caps, ToolBox};
use session::Session;

/// The value written to `agentType`.
pub const AGENT_TYPE: &str = "isonomic";

/// Loop limits. All are configuration; the defaults are the spec's
/// starting point for open-weight models (5.4), tuned at Milestone 5.
#[derive(Debug, Clone)]
pub struct LoopConfig {
    pub max_turns: u32,
    /// Input plus output tokens one batch may spend before the final ask.
    pub max_tokens: Option<u64>,
    /// Wall-clock limit on one model call.
    pub call_timeout: Duration,
    /// R1's `maxRepairs` for the field-repair loop.
    pub max_field_repairs: usize,
    pub caps: Caps,
    /// An executable serving C1's parse for `sol_entry_points` in a
    /// process of its own; `None` parses in this process.
    pub sol_worker: Option<PathBuf>,
}

impl Default for LoopConfig {
    fn default() -> Self {
        LoopConfig {
            max_turns: 40,
            max_tokens: None,
            call_timeout: Duration::from_secs(600),
            max_field_repairs: 2,
            caps: Caps::default(),
            sol_worker: None,
        }
    }
}

impl LoopConfig {
    /// Applies R1's per-run overrides from the investigator config map
    /// (`maxTurns`, and ours, `maxTokens`).
    fn with_overrides(&self, config: &Map<String, Value>) -> LoopConfig {
        let mut c = self.clone();
        if let Some(n) = config.get("maxTurns").and_then(Value::as_u64) {
            c.max_turns = n.clamp(1, u64::from(u32::MAX)) as u32;
        }
        if let Some(n) = config.get("maxTokens").and_then(Value::as_u64) {
            c.max_tokens = Some(n);
        }
        c
    }
}

/// Maps a project ID to its debug directory.
pub type DebugDirFn = Box<dyn Fn(&str) -> Option<PathBuf> + Send + Sync>;

pub struct ChatInvestigator {
    client: Arc<dyn ModelClient>,
    config: LoopConfig,
    /// Where unparseable answers are written, per project.
    debug_dir: Option<DebugDirFn>,
    clock: Arc<dyn Clock>,
}

impl ChatInvestigator {
    pub fn new(client: Arc<dyn ModelClient>, config: LoopConfig) -> Self {
        ChatInvestigator { client, config, debug_dir: None, clock: Arc::new(SystemClock) }
    }

    /// Sets how a project ID maps to its debug directory.
    pub fn with_debug_dir(
        mut self,
        f: impl Fn(&str) -> Option<PathBuf> + Send + Sync + 'static,
    ) -> Self {
        self.debug_dir = Some(Box::new(f));
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    fn debug(&self, project_id: &str) -> Option<PathBuf> {
        self.debug_dir.as_ref().and_then(|f| f(project_id))
    }
}

#[async_trait]
impl Investigator for ChatInvestigator {
    fn agent_type(&self) -> &str {
        AGENT_TYPE
    }

    async fn investigate(
        &self,
        p: InvestigateParams<'_>,
    ) -> Result<InvestigateOutput, InvestigateError> {
        let cfg = self.config.with_overrides(&p.config);
        let model = self.client.describe().name;
        let emit = |kind, message: String| {
            (p.on_progress)(AgentProgress { kind, message, candidate_file: None })
        };
        emit(
            ProgressKind::Started,
            format!("Investigating {} file(s) with {model}", p.batch.len()),
        );
        let tools = ToolBox::new(&p.project_root, cfg.caps.clone())
            .map_err(|e| InvestigateError::Failed(format!("project root: {e}")))?
            .with_sol_worker(cfg.sol_worker.clone());
        let prompt = build_investigate_prompt(&p.prompt_template, &p.project_info, p.batch);
        let started = Instant::now();
        let mut s = Session::new(
            self.client.as_ref(),
            Arc::new(tools),
            prompt,
            cfg.call_timeout,
            p.cancel.clone(),
            p.on_progress,
        );
        s.meter = p.tokens.clone();
        let text = s.run(cfg.max_turns, cfg.max_tokens).await?;
        if text.trim().is_empty() {
            return Err(InvestigateError::Failed(
                "The model produced no answer for this batch.".to_owned(),
            ));
        }
        let debug_dir = self.debug(&p.project_id);
        let dump = |text: &str, error: &str| {
            write_parse_failure_debug(
                debug_dir.as_deref(),
                self.clock.now_ms(),
                "investigate",
                AGENT_TYPE,
                text,
                error,
                p.batch,
            )
        };

        let parsed = match parse_investigate_results(&text, p.batch) {
            Ok(parsed) => parsed,
            Err(err) => {
                emit(
                    ProgressKind::Thinking,
                    "The model's answer was not JSON; requesting JSON-only repair".to_owned(),
                );
                let Some(repair) = s.follow_up(&json_repair_prompt(p.batch)).await? else {
                    dump(&text, &err);
                    return Err(InvestigateError::Failed(err));
                };
                match parse_investigate_results(&repair, p.batch) {
                    Ok(parsed) => {
                        emit(ProgressKind::Thinking, "JSON repair succeeded".to_owned());
                        parsed
                    }
                    Err(repair_err) => {
                        let combined = format!(
                            "JSON repair follow-up also failed: {repair_err}. Original parse error: {err}"
                        );
                        dump(&repair_failure_text(&text, &repair), &combined);
                        return Err(InvestigateError::Failed(combined));
                    }
                }
            }
        };

        let mut results = parsed.results;
        let mut invalid = parsed.invalid;
        let mut attempts = 0;
        while !invalid.is_empty() && attempts < cfg.max_field_repairs {
            attempts += 1;
            emit(
                ProgressKind::Thinking,
                format!(
                    "{} finding(s) failed field validation; requesting field-repair (attempt {attempts}/{})",
                    invalid.len(),
                    cfg.max_field_repairs
                ),
            );
            let Some(repair) = s.follow_up(&field_repair_prompt(&invalid)).await? else { break };
            match parse_investigate_results(&repair, p.batch) {
                Ok(repaired) => invalid = merge_repaired(&mut results, repaired),
                Err(_) => {
                    emit(
                        ProgressKind::Thinking,
                        "Field-repair answer was not parseable JSON; stopping repair".to_owned(),
                    );
                    break;
                }
            }
        }
        if !invalid.is_empty() {
            let summary: Vec<String> =
                invalid.iter().take(5).map(|e| format!("{}: {}", e.file_path, e.issues)).collect();
            emit(
                ProgressKind::Thinking,
                format!(
                    "Dropping {} finding(s) that failed field validation after {attempts} repair attempt(s): {}",
                    invalid.len(),
                    summary.join(" | ")
                ),
            );
            let raw: Vec<Value> = invalid
                .iter()
                .map(|e| serde_json::json!({"filePath": e.file_path, "raw": e.raw, "issues": e.issues}))
                .collect();
            dump(
                &serde_json::to_string_pretty(&raw).unwrap_or_default(),
                &format!(
                    "{} finding(s) failed field validation after {attempts} field-repair attempt(s)",
                    invalid.len()
                ),
            );
        }

        let refusal =
            s.follow_up(REFUSAL_FOLLOWUP_PROMPT).await?.and_then(|r| parse_refusal_report(&r));
        if let Some(r) = refusal.as_ref().filter(|r| r.refused) {
            let what = r.reason.clone().unwrap_or_else(|| {
                r.skipped
                    .iter()
                    .flatten()
                    .map(|s| s.file_path.clone().unwrap_or_else(|| "?".into()))
                    .collect::<Vec<_>>()
                    .join(", ")
            });
            emit(ProgressKind::Thinking, format!("Refusal detected: {what}"));
        }

        let duration_ms = started.elapsed().as_millis() as f64;
        emit(
            ProgressKind::Complete,
            format!(
                "Investigation complete ({:.1}s, {} turns, {} tool calls, {} tokens{})",
                duration_ms / 1000.0,
                s.turns,
                s.tool_calls,
                s.tokens(),
                if refusal.as_ref().is_some_and(|r| r.refused) { ", refusal" } else { "" }
            ),
        );
        Ok(InvestigateOutput { results, meta: batch_meta(&s, duration_ms, refusal) })
    }

    async fn revalidate(
        &self,
        p: RevalidateParams<'_>,
    ) -> Result<RevalidateOutput, InvestigateError> {
        revalidate::revalidate(self, p).await
    }

    /// The whole-project assessment (`report --maturity`): the tool loop
    /// over the project with the prompt as given, and the answer's text.
    /// The tools read only, as for every batch.
    async fn assess(&self, p: AssessParams<'_>) -> Result<Option<AssessOutput>, InvestigateError> {
        let cfg = self.config.with_overrides(&p.config);
        let tools = ToolBox::new(&p.project_root, cfg.caps.clone())
            .map_err(|e| InvestigateError::Failed(format!("project root: {e}")))?
            .with_sol_worker(cfg.sol_worker.clone());
        let started = Instant::now();
        let mut s = Session::new(
            self.client.as_ref(),
            Arc::new(tools),
            p.prompt,
            cfg.call_timeout,
            p.cancel.clone(),
            p.on_progress,
        );
        s.meter = p.tokens.clone();
        s.max_cost_usd = p.max_cost_usd;
        s.spend = Some(p.spend.clone());
        let text = s.run(cfg.max_turns, cfg.max_tokens).await?;
        let meta = batch_meta(&s, started.elapsed().as_millis() as f64, None);
        let limit = s.exhausted.map(|e| e.phrase().to_owned());
        Ok(Some(AssessOutput { text, meta, limit }))
    }

    /// One tool-less turn, as triage asks (spec 5.10, context building).
    async fn build_context(
        &self,
        p: ContextParams<'_>,
    ) -> Result<Option<ContextOutput>, InvestigateError> {
        let cfg = self.config.with_overrides(&p.config);
        let started = Instant::now();
        let reply =
            crate::triage::ask(self.client.as_ref(), p.prompt, cfg.call_timeout, p.cancel).await?;
        let (input, output) =
            (reply.usage.input_tokens.unwrap_or(0), reply.usage.output_tokens.unwrap_or(0));
        p.tokens.add_reply(reply.usage.input_tokens, reply.usage.output_tokens, reply.cost_usd);
        let meta = BatchMeta {
            duration_ms: started.elapsed().as_millis() as f64,
            duration_api_ms: Some(reply.duration_ms as f64),
            num_turns: Some(1.0),
            cost_usd: reply.cost_usd,
            agent_session_id: None,
            usage: Some(Usage {
                input_tokens: Num::from(input),
                output_tokens: Num::from(output),
                cache_read_input_tokens: Num::from(reply.usage.cached_input_tokens.unwrap_or(0)),
                cache_creation_input_tokens: Num::from(0u64),
                extra: Default::default(),
            }),
            refusal: None,
        };
        Ok(Some(ContextOutput { text: reply.text(), meta }))
    }
}

/// The batch's timing, turns, cost and token use.
fn batch_meta(s: &Session<'_>, duration_ms: f64, refusal: Option<RefusalReport>) -> BatchMeta {
    BatchMeta {
        duration_ms,
        duration_api_ms: Some(s.api_ms as f64),
        num_turns: Some(f64::from(s.turns)),
        cost_usd: s.cost_usd,
        agent_session_id: None,
        usage: Some(Usage {
            input_tokens: Num::from(s.input_tokens),
            output_tokens: Num::from(s.output_tokens),
            cache_read_input_tokens: Num::from(s.cached_tokens),
            cache_creation_input_tokens: Num::from(0u64),
            extra: Default::default(),
        }),
        refusal,
    }
}
