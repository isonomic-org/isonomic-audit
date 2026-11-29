// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `revalidate`: port of R1's `revalidate()` in `processor/src/index.ts`.
//!
//! Selects files with findings to check, orders them by their most severe
//! finding and then noise, batches them, and asks the investigator for a
//! verdict on each finding. Each invocation's verdicts are reconciled and
//! written at once (see [`invoke`]); findings still without a verdict are
//! retried per file, then one at a time. A quota stop cancels the run and
//! launches no more batches. Files are not claimed, as in R1. After the
//! batches, the variant passes (Isonomic addition, [`variants`]) look for
//! more of what the run confirmed; what they find is revalidated by the
//! same stages.
//!
//! Not ported, as for `process`: the content-filter brake.

mod artifact;
mod invoke;
mod variants;

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use isonomic_audit_agent::reconcile::{ExpectedFinding, expected_findings};
use isonomic_audit_core::registry::{CancelToken, Investigator, NoiseTier};
use isonomic_audit_core::run::{NewRun, create_run_meta, default_concurrency};
use isonomic_audit_core::shutdown::register_active_run;
use isonomic_audit_core::types::{
    FileRecord, ProcessorConfig, RunPhase, RunStats, RunType, Severity,
};
use isonomic_audit_core::{Num, Store, StoreError};
use serde_json::{Map, Value};

use crate::batch::batch_candidates;
use crate::join::join_all;
use crate::process::{EnrichFn, ProcessError, ProcessProgress, ProgressFn, ProgressType, emit};
use crate::select::noise_score;
use invoke::{Invocation, Run};
pub use variants::{DEFAULT_MAX_VARIANT_PASSES, MAX_VARIANT_TARGETS};

/// Files per revalidation batch. R1 uses five; ours is one, as for
/// `process`, for open-weight models.
pub const DEFAULT_REVALIDATE_BATCH_SIZE: usize = 1;

pub struct RevalidateOptions {
    pub store: Arc<Store>,
    pub project_id: String,
    /// Record verdicts under this existing run.
    pub run_id: Option<String>,
    pub new_run_id: Option<String>,
    pub investigator: Arc<dyn Investigator>,
    pub model: String,
    pub config: Map<String, Value>,
    pub min_severity: Option<Severity>,
    /// Re-check findings that already have a verdict.
    pub force: bool,
    pub limit: Option<usize>,
    pub concurrency: Option<usize>,
    pub batch_size: Option<usize>,
    pub filter: Option<String>,
    pub root_override: Option<PathBuf>,
    pub manifest_path: Option<PathBuf>,
    pub only_slugs: Vec<String>,
    pub skip_slugs: Vec<String>,
    /// Let `duplicateOf` point at a finding in another file of the batch.
    pub cross_file_duplicates: bool,
    /// Repo context; `None` reads `data/<id>/INFO.md`.
    pub project_info: Option<String>,
    pub noise_tier: Arc<dyn Fn(&str) -> NoiseTier + Send + Sync>,
    pub enrich: Option<EnrichFn>,
    /// Isonomic addition: caps on cost, tokens and time, as on `process`.
    pub budgets: crate::process::Budgets,
    /// Variant analysis: at most this many follow-up passes, one per root
    /// cause this run confirmed in a finding from a full `process` run (a
    /// hand-run audit). 0, the default here, turns it off.
    pub max_variant_passes: usize,
    pub cancel: CancelToken,
    pub on_progress: Option<ProgressFn>,
}

impl RevalidateOptions {
    pub fn new(store: Arc<Store>, project_id: &str, investigator: Arc<dyn Investigator>) -> Self {
        RevalidateOptions {
            store,
            project_id: project_id.to_owned(),
            run_id: None,
            new_run_id: None,
            model: investigator.agent_type().to_owned(),
            investigator,
            config: Map::new(),
            min_severity: None,
            force: false,
            limit: None,
            concurrency: None,
            batch_size: None,
            filter: None,
            root_override: None,
            manifest_path: None,
            only_slugs: Vec::new(),
            skip_slugs: Vec::new(),
            cross_file_duplicates: false,
            project_info: None,
            noise_tier: Arc::new(|_| NoiseTier::Normal),
            enrich: None,
            budgets: Default::default(),
            max_variant_passes: 0,
            cancel: CancelToken::new(),
            on_progress: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RevalidateOutcome {
    pub run_id: String,
    pub revalidated: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub fixed: usize,
    pub uncertain: usize,
    pub duplicates: usize,
    /// Duplicate verdicts discarded for pointing at no primary, at
    /// themselves or at another duplicate; retried next run.
    pub duplicates_rejected: usize,
    /// Findings this run asked about.
    pub requested: usize,
    /// Findings still without a verdict; non-empty means the run is
    /// incomplete.
    pub unresolved: Vec<ExpectedFinding>,
    pub quota_exhausted: Option<String>,
    /// The cost, token or duration budget that stopped the run.
    pub budget_reached: Option<String>,
    pub total_cost_usd: f64,
    /// Variant passes run; their findings are in the counts above.
    pub variant_passes: usize,
    /// Findings the variant passes added.
    pub variant_findings: usize,
    /// Eligible root causes left without a pass by the cap.
    pub variant_root_causes_skipped: usize,
    /// Variant passes that failed (other than a quota or a stop), store
    /// errors in the variant phase included.
    pub variant_errors: usize,
    /// Warnings from the variant phase.
    pub warnings: Vec<String>,
}

/// R1's `SEVERITY_ORDER`: the declaration order.
fn rank(s: Severity) -> u8 {
    s as u8
}

fn progress(
    kind: ProgressType,
    message: String,
    idx: Option<usize>,
    total: usize,
) -> ProcessProgress {
    ProcessProgress {
        kind,
        message,
        batch_index: idx,
        total_batches: idx.map(|_| total),
        agent_progress: None,
    }
}

/// The files with a finding this run should check, in R1's order.
fn select(
    o: &RevalidateOptions,
    all: Vec<FileRecord>,
    manifest: Option<&HashSet<String>>,
) -> Vec<FileRecord> {
    let only: HashSet<&str> = o.only_slugs.iter().map(String::as_str).collect();
    let skip: HashSet<&str> = o.skip_slugs.iter().map(String::as_str).collect();
    let mut out: Vec<FileRecord> = all
        .into_iter()
        .filter(|r| !r.findings.is_empty())
        .filter(|r| o.filter.as_deref().is_none_or(|f| r.file_path.starts_with(f)))
        .filter(|r| {
            r.findings.iter().any(|f| {
                (o.force || f.revalidation.is_none())
                    && o.min_severity.is_none_or(|m| rank(f.severity) <= rank(m))
                    && (only.is_empty() || only.contains(f.vuln_slug.as_str()))
                    && !skip.contains(f.vuln_slug.as_str())
            })
        })
        .filter(|r| manifest.is_none_or(|m| m.contains(&r.file_path)))
        .collect();
    let best =
        |r: &FileRecord| r.findings.iter().map(|f| rank(f.severity)).min().unwrap_or(u8::MAX);
    let noise = |r: &FileRecord| {
        let slugs: Vec<&str> = r.candidates.iter().map(|c| c.vuln_slug.as_str()).collect();
        noise_score(&slugs, o.noise_tier.as_ref())
    };
    out.sort_by(|a, b| best(a).cmp(&best(b)).then_with(|| noise(a).cmp(&noise(b))));
    if let Some(l) = o.limit
        && l > 0
    {
        out.truncate(l);
    }
    out
}

/// Runs `revalidate`. Errors before the batch phase mark the run `error`.
pub async fn revalidate(o: RevalidateOptions) -> Result<RevalidateOutcome, ProcessError> {
    let store = Arc::clone(&o.store);
    let project = store.read_project_config(&o.project_id)?;
    let root = match &o.root_override {
        Some(r) => std::path::absolute(r).unwrap_or_else(|_| r.clone()),
        None => PathBuf::from(&project.root_path),
    };
    if !root.exists() {
        let from = if o.root_override.is_some() {
            "--root".to_owned()
        } else {
            format!("data/{}/project.json:rootPath", o.project_id)
        };
        return Err(ProcessError::Invalid(format!(
            "Project root does not exist: {}\n  (came from {from})\n  Re-scan with the correct path: \
             isonomic-audit scan --project-id {} --root <correct-path>",
            root.display(),
            o.project_id
        )));
    }
    let manifest = o.manifest_path.as_deref().map(crate::process::read_manifest).transpose()?;
    let data_dir = store.root().data_dir(&o.project_id).map_err(StoreError::from)?;
    let project_info = o
        .project_info
        .clone()
        .unwrap_or_else(|| std::fs::read_to_string(data_dir.join("INFO.md")).unwrap_or_default());
    let agent_type = o.investigator.agent_type().to_owned();
    let run_id = match &o.run_id {
        Some(id) => id.clone(),
        None => {
            let meta = create_run_meta(
                store.clock(),
                NewRun {
                    project_id: &o.project_id,
                    root_path: &root,
                    kind: RunType::Revalidate,
                    scanner_config: None,
                    processor_config: Some(ProcessorConfig {
                        agent_type,
                        model: o.model.clone(),
                        model_config: o.config.clone(),
                        invocation_mode: None,
                        source: None,
                        extra: Default::default(),
                    }),
                    run_id: o.new_run_id.clone(),
                },
            )
            .map_err(|e| ProcessError::Invalid(e.to_string()))?;
            store.write_run_meta(&meta)?;
            meta.run_id
        }
    };
    let _active = register_active_run(Arc::clone(&store), &o.project_id, &run_id);
    let artifacts = data_dir.join("revalidation").join(&run_id);
    let body = run_body(&o, &run_id, &root, project_info, artifacts, manifest.as_ref()).await;
    if body.is_err() {
        let _ = store.complete_run(&o.project_id, &run_id, RunPhase::Error, None);
    }
    body
}

async fn run_body(
    o: &RevalidateOptions,
    run_id: &str,
    root: &Path,
    project_info: String,
    artifacts: PathBuf,
    manifest: Option<&HashSet<String>>,
) -> Result<RevalidateOutcome, ProcessError> {
    let store = &o.store;
    let selected = select(o, store.load_all_file_records(&o.project_id)?, manifest);
    // A resumed run may still owe variant passes.
    let resumed = o.run_id.is_some() && o.max_variant_passes > 0;
    if selected.is_empty() && !resumed {
        emit(
            &o.on_progress,
            progress(ProgressType::AllComplete, "No findings to revalidate".into(), None, 0),
        );
        let stats = RunStats { findings_revalidated: Some(Num::from(0u32)), ..Default::default() };
        store.complete_run(&o.project_id, run_id, RunPhase::Done, Some(&stats))?;
        return Ok(RevalidateOutcome { run_id: run_id.to_owned(), ..Default::default() });
    }
    let batches =
        batch_candidates(selected, o.batch_size.unwrap_or(DEFAULT_REVALIDATE_BATCH_SIZE).max(1));
    let total = batches.len();
    let concurrency = o.concurrency.unwrap_or_else(default_concurrency).max(1);
    let run = Run::new(o, run_id, root, project_info, artifacts, total);
    let queue: Mutex<VecDeque<Queued>> =
        Mutex::new(batches.into_iter().enumerate().map(|(i, b)| (i, b, None)).collect());
    let worker = || async {
        loop {
            if run.stop.is_cancelled() {
                return;
            }
            let Some((idx, batch, only)) = invoke::lock(&queue).pop_front() else { return };
            revalidate_batch(&run, batch, idx, only).await;
        }
    };
    let work = async {
        join_all((0..concurrency.min(total)).map(|_| worker()).collect()).await;
        if o.max_variant_passes == 0 || run.stop.is_cancelled() {
            return;
        }
        // Exactly one level: what these passes find is revalidated below
        // and never itself gets a pass.
        let found = variants::hunt(&run).await;
        let mut records = Vec::new();
        for path in found.keys() {
            match store.read_file_record(&o.project_id, path) {
                Ok(r) => records.extend(r),
                Err(e) => run.warn(format!("[isonomic-audit] variant revalidation: {e}")),
            }
        }
        let size = o.batch_size.unwrap_or(DEFAULT_REVALIDATE_BATCH_SIZE).max(1);
        let batches = batch_candidates(records, size);
        let first = run.add_batches(batches.len());
        let n = batches.len();
        for (i, b) in batches.into_iter().enumerate() {
            let only = b.iter().flat_map(|r| found[&r.file_path].iter().cloned()).collect();
            invoke::lock(&queue).push_back((first + i, b, Some(only)));
        }
        join_all((0..concurrency.min(n)).map(|_| worker()).collect()).await;
    };
    {
        tokio::pin!(work);
        let limit = o.budgets.max_duration;
        let mut timed = limit.is_none();
        let deadline = tokio::time::Instant::now() + limit.unwrap_or_default();
        loop {
            tokio::select! {
                _ = &mut work => break,
                _ = o.cancel.cancelled() => { run.stop.cancel(); break }
                _ = tokio::time::sleep_until(deadline), if !timed => {
                    timed = true;
                    run.out_of_time(limit.unwrap_or_default());
                }
            }
        }
    }
    // An external cancel leaves the workers mid-batch; their writes so far
    // are on disk and the run is closed by the interrupt handler.
    if o.cancel.is_cancelled() {
        return Err(ProcessError::Invalid("revalidation cancelled".into()));
    }
    Ok(run.finish()?)
}

/// R1's `revalidateBatch`: the initial invocation, then per-file and
/// per-finding retries for what is still unresolved.
async fn revalidate_batch(
    run: &Run<'_>,
    mut batch: Vec<FileRecord>,
    idx: usize,
    only: Option<Vec<String>>,
) {
    let wanted: Option<HashSet<String>> = only.as_ref().map(|v| v.iter().cloned().collect());
    let requested = expected_findings(&mut batch, run.o.force, wanted.as_ref());
    let in_flight = run.started(requested.len());
    run.emit(
        ProgressType::BatchStarted,
        format!(
            "Revalidating batch {}/{} ({} files, {} findings, {in_flight} in flight)",
            idx + 1,
            run.total(),
            batch.len(),
            requested.len()
        ),
        idx,
    );
    match run_stages(run, &mut batch, idx, only).await {
        Ok((first, persisted, unresolved)) => {
            let (in_flight, done) = run.finished(&unresolved);
            run.emit(
                ProgressType::BatchComplete,
                format!(
                    "Batch {}/{}: requested {}, returned {}, matched {}, persisted {persisted}{} ({in_flight} in flight, {done}/{} done)",
                    idx + 1,
                    run.total(),
                    first.expected,
                    first.returned,
                    first.matched,
                    if unresolved.is_empty() { String::new() } else { format!(", unresolved {}", unresolved.len()) },
                    run.total()
                ),
                idx,
            );
        }
        Err(err) => {
            let lost: Vec<ExpectedFinding> =
                requested.into_iter().filter(|e| !run.done_this_run(&batch, e)).collect();
            let (in_flight, done) = run.failed(&err, &lost);
            run.emit(
                ProgressType::BatchComplete,
                format!(
                    "Batch {}/{} failed: {err} ({in_flight} in flight, {done}/{} done)",
                    idx + 1,
                    run.total(),
                    run.total()
                ),
                idx,
            );
        }
    }
}

type Stages = (invoke::Counts, usize, Vec<ExpectedFinding>);
/// A batch's index, its files, and the findings it asks about (`None`:
/// every finding the run selects).
type Queued = (usize, Vec<FileRecord>, Option<Vec<String>>);

async fn run_stages(
    run: &Run<'_>,
    batch: &mut [FileRecord],
    idx: usize,
    only: Option<Vec<String>>,
) -> Result<Stages, isonomic_audit_core::registry::InvestigateError> {
    let label = if only.is_some() { "variants" } else { "initial" }.into();
    let first = run.invoke(Invocation { files: batch, only, idx, label }).await?;
    let mut persisted = first.persisted;
    let mut unresolved = first.unresolved.clone();
    let mut per_file_size = std::collections::HashMap::new();
    if !unresolved.is_empty() && !run.stop.is_cancelled() {
        run.emit(
            ProgressType::BatchComplete,
            format!(
                "Batch {}/{}: {} unresolved after repair — retrying per file",
                idx + 1,
                run.total(),
                unresolved.len()
            ),
            idx,
        );
        let mut order: Vec<String> = Vec::new();
        for e in &unresolved {
            if !order.contains(&e.file_path) {
                order.push(e.file_path.clone());
            }
        }
        let mut next = Vec::new();
        for path in order {
            let findings: Vec<ExpectedFinding> =
                unresolved.iter().filter(|e| e.file_path == path).cloned().collect();
            let Some(fi) =
                batch.iter().position(|f| f.file_path == path).filter(|_| !run.stop.is_cancelled())
            else {
                next.extend(findings);
                continue;
            };
            per_file_size.insert(path.clone(), findings.len());
            let ids = findings.iter().map(|e| e.finding_id.clone()).collect();
            let label = format!("retry-file:{path}");
            let res = run.invoke_safe(&mut batch[fi..=fi], ids, idx, label, findings).await?;
            persisted += res.persisted;
            next.extend(res.unresolved);
        }
        unresolved = next;
    }
    if !unresolved.is_empty() && !run.stop.is_cancelled() {
        // A finding whose per-file retry asked for it alone is not asked
        // again; those keep their place ahead of the individual retries.
        let (individual, mut next): (Vec<_>, Vec<_>) = std::mem::take(&mut unresolved)
            .into_iter()
            .partition(|e| per_file_size.get(&e.file_path).copied().unwrap_or(0) > 1);
        for e in individual {
            let fi = batch.iter().position(|f| f.file_path == e.file_path);
            match fi.filter(|_| !run.stop.is_cancelled()) {
                Some(fi) => {
                    let label = format!("retry-finding:{}", e.finding_id);
                    let ids = vec![e.finding_id.clone()];
                    let res =
                        run.invoke_safe(&mut batch[fi..=fi], ids, idx, label, vec![e]).await?;
                    persisted += res.persisted;
                    next.extend(res.unresolved);
                }
                None => next.push(e),
            }
        }
        unresolved = next;
    }
    Ok((first, persisted, unresolved))
}
