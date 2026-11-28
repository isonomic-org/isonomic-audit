// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! One revalidation invocation (R1's `runRevalidateInvocation`): ask the
//! investigator, reconcile its verdicts, apply them in two passes, add a
//! per-file analysis entry, write the records, and keep an artifact of
//! the exchange under `data/<id>/revalidation/<run>/`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use isonomic_audit_agent::reconcile::{
    ExpectedFinding, ReconcileMatch, Reconciled, alias_map, expected_findings, reconcile,
    resolve_duplicate_ref,
};
use isonomic_audit_core::registry::{
    AgentProgress, CancelToken, InvestigateError, ProgressKind, RevalidateOutput, RevalidateParams,
    RevalidateVerdict, TokenMeter,
};
use isonomic_audit_core::types::{
    AnalysisEntry, AnalysisPhase, FileRecord, Revalidation, RunPhase, RunStats, Usage, Verdict,
};
use isonomic_audit_core::{Num, StoreError};
use serde_json::{Value, json};

use super::artifact::{expected_json, match_json, raw_json, verdict_json};
use super::{RevalidateOptions, RevalidateOutcome, progress};
use crate::process::{ProcessProgress, ProgressType, emit};

pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Default)]
struct State {
    revalidated: usize,
    tp: usize,
    fp: usize,
    fixed: usize,
    uncertain: usize,
    duplicates: usize,
    /// Keyed by finding ID: split retries reject the same finding again.
    dupe_rejected: HashSet<String>,
    cost_usd: f64,
    requested: usize,
    unresolved: Vec<ExpectedFinding>,
    in_flight: usize,
    completed: usize,
    quota: Option<String>,
    tokens: u64,
    /// Fed by the investigator; counts failed invocations too.
    meter: TokenMeter,
    /// The budget that stopped the run, as a sentence.
    pub(super) budget: Option<String>,
    artifact_seq: usize,
}

pub(super) struct Run<'a> {
    pub(super) o: &'a RevalidateOptions,
    run_id: &'a str,
    root: &'a Path,
    project_info: String,
    artifacts: PathBuf,
    pub(super) total: usize,
    /// Cancelled on a quota stop or an external cancel.
    pub(super) stop: CancelToken,
    state: Mutex<State>,
}

pub(super) struct Invocation<'b> {
    pub(super) files: &'b mut [FileRecord],
    pub(super) only: Option<Vec<String>>,
    pub(super) idx: usize,
    pub(super) label: String,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Counts {
    pub(super) expected: usize,
    pub(super) returned: usize,
    pub(super) matched: usize,
    pub(super) persisted: usize,
    pub(super) unresolved: Vec<ExpectedFinding>,
}

impl<'a> Run<'a> {
    pub(super) fn new(
        o: &'a RevalidateOptions,
        run_id: &'a str,
        root: &'a Path,
        project_info: String,
        artifacts: PathBuf,
        total: usize,
    ) -> Self {
        Run {
            o,
            run_id,
            root,
            project_info,
            artifacts,
            total,
            stop: CancelToken::new(),
            state: Mutex::new(State {
                meter: TokenMeter::with_limit(o.budgets.max_tokens),
                ..State::default()
            }),
        }
    }

    pub(super) fn emit(&self, kind: ProgressType, message: String, idx: usize) {
        emit(&self.o.on_progress, progress(kind, message, Some(idx), self.total));
    }

    pub(super) fn started(&self, requested: usize) -> usize {
        let mut s = lock(&self.state);
        s.requested += requested;
        s.in_flight += 1;
        s.in_flight
    }

    pub(super) fn finished(&self, unresolved: &[ExpectedFinding]) -> (usize, usize) {
        let mut s = lock(&self.state);
        s.unresolved.extend_from_slice(unresolved);
        s.in_flight -= 1;
        s.completed += 1;
        (s.in_flight, s.completed)
    }

    pub(super) fn failed(
        &self,
        err: &InvestigateError,
        lost: &[ExpectedFinding],
    ) -> (usize, usize) {
        let mut s = lock(&self.state);
        if let InvestigateError::QuotaExhausted(m) = err
            && s.quota.is_none()
        {
            s.quota = Some(m.clone());
            self.stop.cancel();
        }
        s.unresolved.extend_from_slice(lost);
        s.in_flight -= 1;
        s.completed += 1;
        (s.in_flight, s.completed)
    }

    /// Whether this finding has a verdict that counts for this run: any
    /// verdict, or with `force` one written by this run (or accepted risk).
    pub(super) fn done_this_run(&self, batch: &[FileRecord], e: &ExpectedFinding) -> bool {
        let f = batch.iter().find(|f| f.file_path == e.file_path).and_then(|r| {
            r.findings.iter().find(|f| f.finding_id.as_deref() == Some(&e.finding_id))
        });
        let Some(f) = f else { return true };
        f.revalidation.as_ref().is_some_and(|rv| {
            !self.o.force || rv.run_id == self.run_id || rv.verdict == Verdict::AcceptedRisk
        })
    }

    /// R1's `runInvocationSafe`: a failure other than a quota stop makes
    /// the requested findings unresolved instead of failing the batch.
    pub(super) async fn invoke_safe(
        &self,
        files: &mut [FileRecord],
        ids: Vec<String>,
        idx: usize,
        label: String,
        fallback: Vec<ExpectedFinding>,
    ) -> Result<Counts, InvestigateError> {
        let shown = label.clone();
        match self.invoke(Invocation { files, only: Some(ids), idx, label }).await {
            Ok(c) => Ok(c),
            Err(e @ InvestigateError::QuotaExhausted(_)) => Err(e),
            Err(e) => {
                let message = format!("Retry {shown} failed: {e}");
                emit(
                    &self.o.on_progress,
                    ProcessProgress {
                        kind: ProgressType::AgentProgress,
                        message: message.clone(),
                        batch_index: Some(idx),
                        total_batches: Some(self.total),
                        agent_progress: Some(AgentProgress {
                            kind: ProgressKind::Error,
                            message,
                            candidate_file: None,
                        }),
                    },
                );
                Ok(Counts { expected: fallback.len(), unresolved: fallback, ..Default::default() })
            }
        }
    }

    pub(super) async fn invoke(&self, inv: Invocation<'_>) -> Result<Counts, InvestigateError> {
        let o = self.o;
        let only: Option<HashSet<String>> = inv.only.as_ref().map(|v| v.iter().cloned().collect());
        let expected = expected_findings(inv.files, o.force, only.as_ref());
        if expected.is_empty() {
            return Ok(Counts::default());
        }
        let idx = inv.idx;
        let meter = lock(&self.state).meter.clone();
        let sink = |a: AgentProgress| {
            emit(
                &o.on_progress,
                ProcessProgress {
                    kind: ProgressType::AgentProgress,
                    message: a.message.clone(),
                    batch_index: Some(idx),
                    total_batches: Some(self.total),
                    agent_progress: Some(a),
                },
            )
        };
        let output = o
            .investigator
            .revalidate(RevalidateParams {
                batch: inv.files,
                project_root: self.root.to_path_buf(),
                project_info: self.project_info.clone(),
                config: o.config.clone(),
                force: o.force,
                only_finding_ids: inv.only.clone(),
                cancel: self.stop.clone(),
                project_id: o.project_id.clone(),
                on_progress: &sink,
                tokens: meter,
            })
            .await
            .inspect_err(|_| self.check_budgets())?;
        self.spend(&output.meta);
        let rec = reconcile(&expected, &output.verdicts);
        let (resolved, persisted) = self.apply(inv.files, &expected, &rec);
        self.record_history(inv.files, &rec, &resolved, &output);
        for file in inv.files.iter_mut() {
            if let Some(enrich) = &o.enrich
                && let Err(e) = enrich(file, self.root)
            {
                eprintln!("[isonomic-audit] enrich failed for {}: {e}", file.file_path);
            }
            if let Err(e) = o.store.write_file_record(file) {
                return Err(InvestigateError::Failed(format!("write {}: {e}", file.file_path)));
            }
        }
        let unresolved: Vec<ExpectedFinding> =
            expected.iter().filter(|e| !resolved.contains(&e.finding_id)).cloned().collect();
        self.write_artifact(json!({
            "batchIndex": idx,
            "label": inv.label,
            "timestamp": o.store.now_iso(),
            "files": inv.files.iter().map(|f| f.file_path.clone()).collect::<Vec<_>>(),
            "requested": expected.iter().map(expected_json).collect::<Vec<_>>(),
            "rawResponses": output.raw_responses.iter().map(raw_json).collect::<Vec<_>>(),
            "repairAttempts": output.repair_attempts,
            "parsedVerdicts": output.verdicts.iter().map(verdict_json).collect::<Vec<_>>(),
            "reconciliation": {
                "matches": rec.matches.iter().map(match_json).collect::<Vec<_>>(),
                "missingFindingIds": rec.missing.iter().map(|e| e.finding_id.clone()).collect::<Vec<_>>(),
                "unknownVerdicts": rec.unknown.iter().map(verdict_json).collect::<Vec<_>>(),
                "ambiguousVerdicts": rec.ambiguous.iter().map(verdict_json).collect::<Vec<_>>(),
            },
            "persistedCount": persisted,
            "unresolvedFindingIds": unresolved.iter().map(|e| e.finding_id.clone()).collect::<Vec<_>>(),
        }));
        Ok(Counts {
            expected: expected.len(),
            returned: output.verdicts.len(),
            matched: rec.matches.len(),
            persisted,
            unresolved,
        })
    }

    /// The two-pass apply. Pass 1 writes every non-duplicate verdict; pass
    /// 2 writes a duplicate only when its primary resolves, is not itself,
    /// and has a non-duplicate verdict. Accepted risk is never
    /// overwritten, nor any verdict outside `force`; both count as
    /// resolved. Returns the resolved IDs and how many verdicts were
    /// written.
    fn apply(
        &self,
        files: &mut [FileRecord],
        expected: &[ExpectedFinding],
        rec: &Reconciled,
    ) -> (HashSet<String>, usize) {
        let force = self.o.force;
        let now = self.o.store.now_iso();
        let aliases = alias_map(expected);
        let mut by_id: HashMap<String, (usize, usize)> = HashMap::new();
        for (fi, file) in files.iter().enumerate() {
            for (j, f) in file.findings.iter().enumerate() {
                if let Some(id) = &f.finding_id {
                    by_id.insert(id.clone(), (fi, j));
                }
            }
        }
        let mut resolved = HashSet::new();
        let mut persisted = 0;
        let mut s = lock(&self.state);
        let new_rev = |v: &RevalidateVerdict, duplicate_of: Option<String>| Revalidation {
            verdict: v.verdict,
            reasoning: v.reasoning.clone(),
            adjusted_severity: if duplicate_of.is_some() { None } else { v.adjusted_severity },
            duplicate_of,
            revalidated_at: now.clone(),
            run_id: self.run_id.to_owned(),
            model: self.o.model.clone(),
            extra: Default::default(),
        };
        let (dupes, firsts): (Vec<&ReconcileMatch>, Vec<&ReconcileMatch>) =
            rec.matches.iter().partition(|m| m.verdict.verdict == Verdict::Duplicate);
        for m in firsts {
            let id = &m.expected.finding_id;
            let Some(&(fi, j)) = by_id.get(id) else { continue };
            let f = &mut files[fi].findings[j];
            if f.revalidation.as_ref().is_some_and(|r| r.verdict == Verdict::AcceptedRisk || !force)
            {
                resolved.insert(id.clone());
                continue;
            }
            f.revalidation = Some(new_rev(&m.verdict, None));
            if let Some(sev) = m.verdict.adjusted_severity {
                f.severity = sev;
            }
            resolved.insert(id.clone());
            s.dupe_rejected.remove(id);
            persisted += 1;
            s.revalidated += 1;
            match m.verdict.verdict {
                Verdict::TruePositive => s.tp += 1,
                Verdict::FalsePositive => s.fp += 1,
                Verdict::Fixed => s.fixed += 1,
                _ => s.uncertain += 1,
            }
        }
        for m in dupes {
            let id = &m.expected.finding_id;
            let Some(&(fi, j)) = by_id.get(id) else { continue };
            if files[fi].findings[j]
                .revalidation
                .as_ref()
                .is_some_and(|r| r.verdict == Verdict::AcceptedRisk || !force)
            {
                resolved.insert(id.clone());
                continue;
            }
            let primary = m.verdict.duplicate_of.as_deref().and_then(|r| {
                resolve_duplicate_ref(r, fi, files, self.o.cross_file_duplicates, &aliases)
                    .map(|p| (r, p))
            });
            let Some((reference, (pi, pj))) = primary.filter(|(_, p)| *p != (fi, j)) else {
                s.dupe_rejected.insert(id.clone());
                continue;
            };
            let pf = &files[pi].findings[pj];
            if pf.revalidation.as_ref().is_none_or(|r| r.verdict == Verdict::Duplicate) {
                s.dupe_rejected.insert(id.clone());
                continue;
            }
            let dup_of = pf.finding_id.clone().unwrap_or_else(|| reference.to_owned());
            files[fi].findings[j].revalidation = Some(new_rev(&m.verdict, Some(dup_of)));
            resolved.insert(id.clone());
            s.dupe_rejected.remove(id);
            persisted += 1;
            s.revalidated += 1;
            s.duplicates += 1;
        }
        (resolved, persisted)
    }

    /// A `revalidate` analysis entry per file, with the invocation's cost,
    /// tokens, time and turns split evenly over the files.
    fn record_history(
        &self,
        files: &mut [FileRecord],
        rec: &Reconciled,
        resolved: &HashSet<String>,
        out: &RevalidateOutput,
    ) {
        let meta = &out.meta;
        let n = files.len().max(1) as f64;
        let usage = meta.usage.as_ref().map(|u| Usage {
            input_tokens: Num(u.input_tokens.get() / n),
            output_tokens: Num(u.output_tokens.get() / n),
            cache_read_input_tokens: Num(u.cache_read_input_tokens.get() / n),
            cache_creation_input_tokens: Num(u.cache_creation_input_tokens.get() / n),
            extra: Default::default(),
        });
        let at = self.o.store.now_iso();
        for file in files.iter_mut() {
            let count = rec
                .matches
                .iter()
                .filter(|m| {
                    resolved.contains(&m.expected.finding_id)
                        && m.expected.file_path == file.file_path
                })
                .count();
            file.analysis_history.push(AnalysisEntry {
                run_id: self.run_id.to_owned(),
                investigated_at: at.clone(),
                duration_ms: Num(meta.duration_ms / n),
                duration_api_ms: meta.duration_api_ms.map(|d| Num(d / n)),
                agent_type: self.o.investigator.agent_type().to_owned(),
                model: self.o.model.clone(),
                model_config: self.o.config.clone(),
                agent_session_id: meta.agent_session_id.clone(),
                finding_count: Num::from(count),
                num_turns: meta.num_turns.map(|t| Num(t / n)),
                phase: Some(AnalysisPhase::Revalidate),
                cost_usd: meta.cost_usd.map(|c| Num(c / n)),
                usage: usage.clone(),
                refusal: meta.refusal.clone(),
                reinvestigate_marker: None,
                extra: Default::default(),
            });
        }
    }

    fn write_artifact(&self, artifact: Value) {
        let seq = {
            let mut s = lock(&self.state);
            s.artifact_seq += 1;
            s.artifact_seq - 1
        };
        let path = self.artifacts.join(format!("invocation-{seq:03}.json"));
        let body = serde_json::to_string_pretty(&artifact).unwrap_or_default() + "\n";
        if let Err(e) =
            std::fs::create_dir_all(&self.artifacts).and_then(|_| std::fs::write(&path, body))
        {
            eprintln!("[isonomic-audit] failed to write revalidation artifact: {e}");
        }
    }

    /// Adds one invocation's cost and tokens; the first budget crossed
    /// stops the run (Isonomic addition, as on `process`).
    fn spend(&self, meta: &isonomic_audit_core::registry::BatchMeta) {
        {
            let mut s = lock(&self.state);
            s.cost_usd += meta.cost_usd.unwrap_or(0.0);
            if let Some(u) = &meta.usage {
                s.tokens += (u.input_tokens.get() + u.output_tokens.get()) as u64;
            }
        }
        self.check_budgets();
    }

    /// Run after every invocation, failed or not.
    fn check_budgets(&self) {
        let b = self.o.budgets;
        let mut s = lock(&self.state);
        let used = s.meter.total().max(s.tokens);
        let hit = match (b.max_cost_usd, b.max_tokens) {
            (Some(max), _) if s.cost_usd >= max => {
                Some(format!("Cost limit ${max:.2} reached (spent ${:.2})", s.cost_usd))
            }
            (_, Some(max)) if used >= max => {
                Some(format!("Token limit {max} reached (used {used})"))
            }
            _ => None,
        };
        if hit.is_some() && s.budget.is_none() {
            s.budget = hit;
            self.stop.cancel();
        }
    }

    /// The duration budget ran out.
    pub(super) fn out_of_time(&self, d: std::time::Duration) {
        lock(&self.state).budget.get_or_insert(format!("Duration limit {}s reached", d.as_secs()));
        self.stop.cancel();
    }

    pub(super) fn finish(self) -> Result<RevalidateOutcome, StoreError> {
        let s = self.state.into_inner().unwrap_or_else(|e| e.into_inner());
        let n = |v: usize| Some(Num::from(v));
        let stats = RunStats {
            findings_revalidated: n(s.revalidated),
            true_positives: n(s.tp),
            false_positives: n(s.fp),
            fixed: n(s.fixed),
            uncertain: n(s.uncertain),
            duplicates: n(s.duplicates),
            total_cost_usd: Some(Num(s.cost_usd)),
            ..Default::default()
        };
        self.o.store.complete_run(&self.o.project_id, self.run_id, RunPhase::Done, Some(&stats))?;
        let rejected = s.dupe_rejected.len();
        let message = match &s.quota {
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
            quota_exhausted: s.quota,
            budget_reached: s.budget,
            total_cost_usd: s.cost_usd,
        })
    }
}
