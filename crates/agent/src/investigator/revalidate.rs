// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The revalidation half of the investigator, as R1's plugins run it: the
//! revalidate prompt, the tool loop, parse with one JSON repair turn, the
//! id-repair loop, and the refusal follow-up.

use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use isonomic_audit_core::registry::{
    AgentProgress, InvestigateError, ProgressKind, RawResponseKind, RevalidateOutput,
    RevalidateParams, RevalidateRawResponse,
};

use super::session::Session;
use super::{
    AGENT_TYPE, ChatInvestigator, batch_meta, repair_failure_text, write_parse_failure_debug,
};
use crate::parse::parse_revalidate_verdicts;
use crate::parse::refusal::parse_refusal_report;
use crate::prompt::{
    REFUSAL_FOLLOWUP_PROMPT, build_revalidate_prompt, revalidate_json_repair_prompt,
};
use crate::revalidate::{FollowUp, MAX_ID_REPAIRS, run_id_repair_loop};
use crate::tools::{Caps, ToolBox};

/// R1's timeout on the per-file `git log` in the prompt.
const PROMPT_GIT_TIMEOUT: Duration = Duration::from_secs(10);

impl FollowUp for Session<'_> {
    fn follow_up(
        &mut self,
        prompt: &str,
    ) -> impl Future<Output = Result<Option<String>, InvestigateError>> + Send {
        Session::follow_up(self, prompt)
    }
}

pub(super) async fn revalidate(
    inv: &ChatInvestigator,
    p: RevalidateParams<'_>,
) -> Result<RevalidateOutput, InvestigateError> {
    let cfg = inv.config.with_overrides(&p.config);
    let model = inv.client.describe().name;
    let emit = |kind, message: String| {
        (p.on_progress)(AgentProgress { kind, message, candidate_file: None })
    };
    let tools = ToolBox::new(&p.project_root, cfg.caps.clone())
        .map_err(|e| InvestigateError::Failed(format!("project root: {e}")))?
        .with_sol_worker(cfg.sol_worker.clone());
    let prompt_tools = ToolBox::new(
        &p.project_root,
        Caps { git_timeout: cfg.caps.git_timeout.min(PROMPT_GIT_TIMEOUT), ..cfg.caps.clone() },
    )
    .ok();
    let only: Option<HashSet<String>> =
        p.only_finding_ids.as_ref().map(|v| v.iter().cloned().collect());
    let (batch, info, force) = (p.batch.to_vec(), p.project_info.clone(), p.force);
    let built = tokio::task::spawn_blocking(move || {
        build_revalidate_prompt(&batch, prompt_tools.as_ref(), &info, force, only.as_ref())
    })
    .await
    .map_err(|e| InvestigateError::Failed(format!("prompt task failed: {e}")))?;
    let expected = built.expected;
    emit(
        ProgressKind::Started,
        format!(
            "Revalidating {} finding(s) across {} file(s) with {model}",
            expected.len(),
            p.batch.len()
        ),
    );

    let started = Instant::now();
    let mut s = Session::new(
        inv.client.as_ref(),
        Arc::new(tools),
        built.prompt,
        cfg.call_timeout,
        p.cancel.clone(),
        p.on_progress,
    );
    s.meter = p.tokens.clone();
    let mut text = s.run(cfg.max_turns, cfg.max_tokens).await?;
    if text.trim().is_empty() {
        return Err(InvestigateError::Failed(
            "The model produced no revalidation answer for this batch.".to_owned(),
        ));
    }
    let debug_dir = inv.debug(&p.project_id);
    let dump = |text: &str, error: &str| {
        write_parse_failure_debug(
            debug_dir.as_deref(),
            inv.clock.now_ms(),
            "revalidate",
            AGENT_TYPE,
            text,
            error,
            p.batch,
        )
    };

    let mut pre = Vec::new();
    let verdicts = match parse_revalidate_verdicts(&text) {
        Ok(v) => v,
        Err(err) => {
            emit(
                ProgressKind::Thinking,
                "The model's revalidation answer was not JSON; requesting JSON-only repair"
                    .to_owned(),
            );
            let prompt = revalidate_json_repair_prompt(&expected);
            let Some(repair) = s.follow_up(&prompt).await? else {
                dump(&text, &err);
                return Err(InvestigateError::Failed(err));
            };
            match parse_revalidate_verdicts(&repair) {
                Ok(v) => {
                    pre.push(RevalidateRawResponse {
                        kind: RawResponseKind::JsonRepair,
                        prompt: Some(prompt),
                        raw_text: std::mem::replace(&mut text, repair),
                        parsed_count: None,
                    });
                    emit(ProgressKind::Thinking, "JSON repair succeeded".to_owned());
                    v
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

    let think = |m: String| emit(ProgressKind::Thinking, m);
    let repair =
        run_id_repair_loop(&expected, verdicts, &text, Some(&mut s), MAX_ID_REPAIRS, &think)
            .await?;

    let refusal =
        s.follow_up(REFUSAL_FOLLOWUP_PROMPT).await?.and_then(|r| parse_refusal_report(&r));
    if let Some(r) = refusal.as_ref().filter(|r| r.refused) {
        let reason = r.reason.clone().unwrap_or_else(|| "see raw".to_owned());
        emit(ProgressKind::Thinking, format!("Refusal detected during revalidation: {reason}"));
    }

    let duration_ms = started.elapsed().as_millis() as f64;
    emit(
        ProgressKind::Complete,
        format!(
            "Revalidation complete ({:.1}s, {} turns, {} tokens, {} verdicts{})",
            duration_ms / 1000.0,
            s.turns,
            s.tokens(),
            repair.verdicts.len(),
            if refusal.as_ref().is_some_and(|r| r.refused) { ", refusal" } else { "" }
        ),
    );
    pre.extend(repair.raw_responses);
    Ok(RevalidateOutput {
        verdicts: repair.verdicts,
        meta: batch_meta(&s, duration_ms, refusal),
        raw_responses: pre,
        repair_attempts: repair.repair_attempts,
    })
}
