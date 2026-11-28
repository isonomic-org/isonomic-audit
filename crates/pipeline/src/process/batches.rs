// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The batch phase of `process`: workers, per-batch investigation and
//! persistence, claim renewal, quota and budget stops.

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use isonomic_audit_core::merge::append_new_findings;
use isonomic_audit_core::registry::{
    AgentProgress, CancelToken, InvestigateError, InvestigateParams, TokenMeter,
};
use isonomic_audit_core::types::{
    AnalysisEntry, AnalysisPhase, FileRecord, FileStatus, RunPhase, RunStats, Usage,
};
use isonomic_audit_core::{Num, Store, StoreError};
use serde_json::{Map, Value};

use super::{
    ProcessError, ProcessOutcome, ProcessParams, ProcessProgress, ProgressType, Prompts,
    Reinvestigate, emit,
};
use crate::join::join_all;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Default)]
struct Totals {
    analyses: usize,
    findings: usize,
    cost_usd: f64,
    input_tokens: f64,
    output_tokens: f64,
    duration_ms: f64,
    completed: usize,
    failed: usize,
    in_flight: usize,
    quota: Option<String>,
    cost_limit: Option<(f64, f64)>,
    token_limit: Option<(u64, u64)>,
    duration_limit: Option<Duration>,
}

enum BatchError {
    Agent(InvestigateError),
    Store(StoreError),
}

impl std::fmt::Display for BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BatchError::Agent(e) => e.fmt(f),
            BatchError::Store(e) => e.fmt(f),
        }
    }
}

/// State the claim heartbeat shares with the workers.
#[derive(Clone, Default)]
struct Claims {
    /// Serialises record writes against renewal, so a renewal never
    /// rewrites a record a batch has just finished.
    gate: Arc<Mutex<()>>,
    /// Paths this run still holds as `processing`.
    held: Arc<Mutex<HashSet<String>>>,
    /// Paths another run has taken over; this run leaves them alone.
    lost: Arc<Mutex<HashSet<String>>>,
}

struct Shared<'a> {
    p: &'a ProcessParams,
    store: &'a Store,
    run_id: &'a str,
    root: &'a Path,
    prompts: &'a Prompts,
    config: Map<String, Value>,
    total: usize,
    cancel: CancelToken,
    tokens: TokenMeter,
    claims: Claims,
    queue: Mutex<Vec<Option<Vec<FileRecord>>>>,
    next: AtomicUsize,
    t: Mutex<Totals>,
}

impl Shared<'_> {
    fn progress(&self, kind: ProgressType, i: usize, message: String) {
        emit(
            &self.p.on_progress,
            ProcessProgress {
                kind,
                message,
                batch_index: Some(i),
                total_batches: Some(self.total),
                agent_progress: None,
            },
        );
    }

    fn write(&self, record: &FileRecord) -> Result<(), StoreError> {
        let _g = lock(&self.claims.gate);
        self.store.write_file_record(record)?;
        if record.status != FileStatus::Processing {
            lock(&self.claims.held).remove(&record.file_path);
        }
        Ok(())
    }

    fn release(&self, record: &mut FileRecord, status: FileStatus) -> Result<(), StoreError> {
        record.status = status;
        record.locked_by_run_id = None;
        record.locked_at = None;
        self.write(record)
    }

    fn is_lost(&self, path: &str) -> bool {
        lock(&self.claims.lost).contains(path)
    }

    /// The first quota stop is recorded and cancels the run.
    fn note_quota(&self, message: &str) {
        let mut t = lock(&self.t);
        if t.quota.is_none() {
            t.quota = Some(message.to_owned());
            self.cancel.cancel();
        }
    }

    fn check_limits(&self) {
        let b = self.p.budgets;
        let mut t = lock(&self.t);
        if let Some(max) = b.max_cost_usd
            && t.cost_usd >= max
            && t.cost_limit.is_none()
        {
            t.cost_limit = Some((max, t.cost_usd));
            self.cancel.cancel();
        }
        // The meter also holds what failed and in-flight batches spent; an
        // investigator that does not feed it is counted from its results.
        let tokens = self.tokens.total().max((t.input_tokens + t.output_tokens) as u64);
        if let Some(max) = b.max_tokens
            && tokens >= max
            && t.token_limit.is_none()
        {
            t.token_limit = Some((max, tokens));
            self.cancel.cancel();
        }
    }

    /// Runs the investigator over `batch` and persists its results. Files
    /// the investigator left out are marked `error`.
    async fn investigate(
        &self,
        batch: &mut [FileRecord],
        i: usize,
    ) -> Result<(usize, usize), BatchError> {
        let p = self.p;
        let sink = |ap: AgentProgress| {
            // Checked on every agent event, so the token limit stops a
            // batch between model calls, not only between batches.
            if p.budgets.max_tokens.is_some() {
                self.check_limits();
            }
            emit(
                &p.on_progress,
                ProcessProgress {
                    kind: ProgressType::AgentProgress,
                    message: ap.message.clone(),
                    batch_index: Some(i),
                    total_batches: Some(self.total),
                    agent_progress: Some(ap),
                },
            )
        };
        let out = p
            .investigator
            .investigate(InvestigateParams {
                batch,
                project_root: self.root.to_path_buf(),
                prompt_template: self.prompts.build(batch),
                project_info: self.prompts.info_for_agent().to_owned(),
                config: self.config.clone(),
                cancel: self.cancel.clone(),
                project_id: p.project_id.clone(),
                on_progress: &sink,
                tokens: self.tokens.clone(),
            })
            .await
            .map_err(BatchError::Agent)?;
        let meta = &out.meta;
        {
            let mut t = lock(&self.t);
            t.cost_usd += meta.cost_usd.unwrap_or(0.0);
            if let Some(u) = &meta.usage {
                t.input_tokens += u.input_tokens.get();
                t.output_tokens += u.output_tokens.get();
            }
            t.duration_ms += meta.duration_ms;
        }

        // Batch-level numbers are split evenly over the files that get an
        // entry, so summing per-file entries gives the run total.
        let n = out
            .results
            .iter()
            .filter(|r| batch.iter().any(|b| b.file_path == r.file_path))
            .count()
            .max(1) as f64;
        let usage = meta.usage.as_ref().map(|u| Usage {
            input_tokens: Num(u.input_tokens.get() / n),
            output_tokens: Num(u.output_tokens.get() / n),
            cache_read_input_tokens: Num(u.cache_read_input_tokens.get() / n),
            cache_creation_input_tokens: Num(u.cache_creation_input_tokens.get() / n),
            extra: u.extra.clone(),
        });
        let marker = match p.reinvestigate {
            Reinvestigate::Marker(m) => Some(Num::from(m)),
            _ => None,
        };

        for res in &out.results {
            let Some(record) = batch.iter_mut().find(|r| r.file_path == res.file_path) else {
                continue;
            };
            let added = append_new_findings(record, res.findings.clone(), self.run_id);
            record.analysis_history.push(AnalysisEntry {
                run_id: self.run_id.to_owned(),
                investigated_at: self.store.now_iso(),
                duration_ms: Num(meta.duration_ms / n),
                duration_api_ms: meta.duration_api_ms.map(|d| Num(d / n)),
                agent_type: p.investigator.agent_type().to_owned(),
                model: p.model.clone(),
                model_config: self.config.clone(),
                agent_session_id: meta.agent_session_id.clone(),
                finding_count: Num::from(added),
                num_turns: meta.num_turns.map(|t| Num(t / n)),
                phase: Some(AnalysisPhase::Process),
                cost_usd: meta.cost_usd.map(|c| Num(c / n)),
                usage: usage.clone(),
                refusal: meta.refusal.clone(),
                reinvestigate_marker: marker,
                extra: Default::default(),
            });
            record.status = FileStatus::Analyzed;
            record.locked_by_run_id = None;
            record.locked_at = None;
            if let Some(enrich) = &p.enrich
                && let Err(e) = enrich(record, self.root)
            {
                eprintln!("[isonomic-audit] enrich failed for {}: {e}", record.file_path);
            }
            self.write(record).map_err(BatchError::Store)?;
            let mut t = lock(&self.t);
            t.analyses += 1;
            t.findings += added; // net-new only
        }

        for record in batch.iter_mut() {
            if !out.results.iter().any(|r| r.file_path == record.file_path) {
                self.release(record, FileStatus::Error).map_err(BatchError::Store)?;
            }
        }
        Ok((out.results.len(), out.results.iter().map(|r| r.findings.len()).sum()))
    }

    async fn process_batch(&self, full: Vec<FileRecord>, i: usize) {
        let total = self.total;
        // A queued file the heartbeat found taken over is that run's now.
        let before = full.len();
        let mut batch: Vec<FileRecord> =
            full.into_iter().filter(|r| !self.is_lost(&r.file_path)).collect();
        if batch.len() < before {
            lock(&self.t).failed += 1;
            self.progress(
                ProgressType::BatchComplete,
                i,
                format!(
                    "Batch {}/{total}: {} file(s) taken over by another run; skipped",
                    i + 1,
                    before - batch.len()
                ),
            );
            if batch.is_empty() {
                return;
            }
        }
        let in_flight = {
            let mut t = lock(&self.t);
            t.in_flight += 1;
            t.in_flight
        };
        self.progress(
            ProgressType::BatchStarted,
            i,
            format!(
                "Processing batch {}/{total} ({} files, {in_flight} in flight)",
                i + 1,
                batch.len()
            ),
        );
        match self.investigate(&mut batch, i).await {
            Ok((analyses, findings)) => {
                let (flight, done) = {
                    let mut t = lock(&self.t);
                    t.in_flight -= 1;
                    t.completed += 1;
                    (t.in_flight, t.completed)
                };
                self.check_limits();
                self.progress(
                    ProgressType::BatchComplete,
                    i,
                    format!(
                        "Batch {}/{total} complete: {analyses} analyses, {findings} findings ({flight} in flight, {done}/{total} done)",
                        i + 1
                    ),
                );
            }
            Err(err) => {
                let (flight, done) = {
                    let mut t = lock(&self.t);
                    t.in_flight -= 1;
                    t.completed += 1;
                    t.failed += 1;
                    (t.in_flight, t.completed)
                };
                if let BatchError::Agent(InvestigateError::QuotaExhausted(m)) = &err {
                    self.note_quota(m);
                }
                self.check_limits();
                for record in &mut batch {
                    if !self.is_lost(&record.file_path) {
                        let _ = self.release(record, FileStatus::Error);
                    }
                }
                self.progress(
                    ProgressType::BatchComplete,
                    i,
                    format!(
                        "Batch {}/{total} failed: {err} ({flight} in flight, {done}/{total} done)",
                        i + 1
                    ),
                );
            }
        }
    }

    async fn worker(&self) {
        loop {
            // Stop pulling batches once the run is cancelled.
            if self.cancel.is_cancelled() {
                return;
            }
            let idx = self.next.fetch_add(1, Ordering::SeqCst);
            if idx >= self.total {
                return;
            }
            let Some(batch) = lock(&self.queue)[idx].take() else { continue };
            self.process_batch(batch, idx).await;
        }
    }
}

/// Renews every claim this run still holds, every `period`.
async fn heartbeat(
    store: Arc<Store>,
    project_id: String,
    run_id: String,
    c: Claims,
    period: Duration,
) {
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    loop {
        tick.tick().await;
        let (store, pid, rid, c) =
            (Arc::clone(&store), project_id.clone(), run_id.clone(), c.clone());
        let _ = tokio::task::spawn_blocking(move || {
            let _g = lock(&c.gate);
            let paths: Vec<String> = lock(&c.held).iter().cloned().collect();
            if paths.is_empty() {
                return;
            }
            if let Ok(lost) = store.renew_claims(&pid, &rid, &paths) {
                let mut held = lock(&c.held);
                for l in &lost {
                    held.remove(l);
                }
                lock(&c.lost).extend(lost);
            }
        })
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_batches(
    p: &ProcessParams,
    store: &Arc<Store>,
    run_id: &str,
    root: &Path,
    prompts: &Prompts,
    config: Map<String, Value>,
    batches: Vec<Vec<FileRecord>>,
    concurrency: usize,
) -> Result<ProcessOutcome, ProcessError> {
    let claims = Claims::default();
    lock(&claims.held).extend(batches.iter().flatten().map(|r| r.file_path.clone()));
    let total = batches.len();
    let s = Shared {
        p,
        store,
        run_id,
        root,
        prompts,
        config,
        total,
        cancel: CancelToken::new(),
        tokens: TokenMeter::new(),
        claims: claims.clone(),
        queue: Mutex::new(batches.into_iter().map(Some).collect()),
        next: AtomicUsize::new(0),
        t: Mutex::new(Totals::default()),
    };
    let beat = tokio::spawn(heartbeat(
        Arc::clone(store),
        p.project_id.clone(),
        run_id.to_owned(),
        claims,
        p.heartbeat.max(Duration::from_millis(10)),
    ));

    let work = join_all((0..concurrency.min(total)).map(|_| s.worker()).collect());
    tokio::pin!(work);
    let deadline = p.budgets.max_duration.map(|d| tokio::time::Instant::now() + d);
    let (mut external, mut timed_out) = (false, deadline.is_none());
    loop {
        tokio::select! {
            _ = &mut work => break,
            _ = p.cancel.cancelled(), if !external => {
                external = true;
                s.cancel.cancel();
            }
            _ = tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)), if !timed_out => {
                timed_out = true;
                lock(&s.t).duration_limit = p.budgets.max_duration;
                s.cancel.cancel();
            }
        }
    }
    beat.abort();

    let t = std::mem::take(&mut *lock(&s.t));
    // A quota or budget stop can leave claimed batches never launched:
    // hand them back now rather than after the stale-claim window.
    if t.quota.is_some()
        || t.cost_limit.is_some()
        || t.token_limit.is_some()
        || t.duration_limit.is_some()
    {
        let left: Vec<Vec<FileRecord>> =
            lock(&s.queue).iter_mut().filter_map(Option::take).collect();
        for mut record in left.into_iter().flatten() {
            if !s.is_lost(&record.file_path) {
                s.release(&mut record, FileStatus::Pending)?;
            }
        }
    }

    let stats = RunStats {
        files_processed: Some(Num::from(t.analyses)),
        findings_count: Some(Num::from(t.findings)),
        total_cost_usd: Some(Num(t.cost_usd)),
        total_input_tokens: Some(Num(t.input_tokens)),
        total_output_tokens: Some(Num(t.output_tokens)),
        total_duration_ms: Some(Num(t.duration_ms)),
        ..Default::default()
    };
    store.complete_run(&p.project_id, run_id, RunPhase::Done, Some(&stats))?;
    let message = match &t.quota {
        Some(_) => format!(
            "Processing stopped: quota exhausted ({} analyses, {} batch(es) failed before stop)",
            t.analyses, t.failed
        ),
        None => format!(
            "Processing complete: {} analyses, {} findings{}",
            t.analyses,
            t.findings,
            if t.failed > 0 { format!(", {} batch(es) failed", t.failed) } else { String::new() }
        ),
    };
    emit(&p.on_progress, super::all_complete(message));
    Ok(ProcessOutcome {
        run_id: run_id.to_owned(),
        analysis_count: t.analyses,
        finding_count: t.findings,
        error_batch_count: t.failed,
        quota_exhausted: t.quota,
        total_cost_usd: Some(t.cost_usd),
        total_tokens: s.tokens.total().max((t.input_tokens + t.output_tokens) as u64),
        cost_limit_reached: t.cost_limit,
        token_limit_reached: t.token_limit,
        duration_limit_reached: t.duration_limit,
        warnings: Vec::new(),
    })
}
