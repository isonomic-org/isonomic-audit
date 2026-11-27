// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `triage`: port of R1's `triage()` in `processor/src/triage.ts`. Findings
//! of one severity go to the model thirty at a time, with no tools, for a
//! priority (P0, P1, P2, skip), exploitability and impact. Verdicts match
//! findings by exact title within the batch. A failed batch is reported
//! and the rest go on, as in R1.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use isonomic_audit_agent::triage::{
    TRIAGE_BATCH_SIZE, TriageItem, ask, build_triage_prompt, parse_triage_verdicts,
};
use isonomic_audit_core::registry::CancelToken;
use isonomic_audit_core::run::{NewRun, create_run_meta, default_concurrency};
use isonomic_audit_core::types::{
    FileRecord, Priority, ProcessorConfig, RunPhase, RunStats, RunType, Severity, Triage,
};
use isonomic_audit_core::{Num, Store, StoreError};
use isonomic_audit_model::ModelClient;

use crate::join::join_all;
use crate::process::{ProcessError, ProcessProgress, ProgressFn, ProgressType, emit};

pub struct TriageOptions {
    pub store: Arc<Store>,
    pub project_id: String,
    pub client: Arc<dyn ModelClient>,
    /// Recorded on each triage verdict and the run.
    pub model: String,
    /// Findings of exactly this severity (R1's default: MEDIUM).
    pub severity: Severity,
    pub force: bool,
    pub limit: Option<usize>,
    pub concurrency: Option<usize>,
    /// Repo context; `None` reads `data/<id>/INFO.md`.
    pub project_info: Option<String>,
    pub call_timeout: Duration,
    pub cancel: CancelToken,
    pub on_progress: Option<ProgressFn>,
}

impl TriageOptions {
    pub fn new(store: Arc<Store>, project_id: &str, client: Arc<dyn ModelClient>) -> Self {
        TriageOptions {
            store,
            project_id: project_id.to_owned(),
            model: client.describe().name,
            client,
            severity: Severity::Medium,
            force: false,
            limit: None,
            concurrency: None,
            project_info: None,
            call_timeout: Duration::from_secs(600),
            cancel: CancelToken::new(),
            on_progress: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TriageOutcome {
    /// `None` when there was nothing to triage (R1 creates no run then).
    pub run_id: Option<String>,
    pub triaged: usize,
    pub p0: usize,
    pub p1: usize,
    pub p2: usize,
    pub skip: usize,
    pub failed_batches: usize,
}

fn note(kind: ProgressType, message: String) -> ProcessProgress {
    ProcessProgress { kind, message, batch_index: None, total_batches: None, agent_progress: None }
}

#[derive(Default)]
struct Tally {
    out: TriageOutcome,
    in_flight: usize,
    done: usize,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub async fn triage(o: TriageOptions) -> Result<TriageOutcome, ProcessError> {
    let store = &o.store;
    let project = store.read_project_config(&o.project_id)?;
    let data_dir = store.root().data_dir(&o.project_id).map_err(StoreError::from)?;
    let info = o
        .project_info
        .clone()
        .unwrap_or_else(|| std::fs::read_to_string(data_dir.join("INFO.md")).unwrap_or_default());
    let started = std::time::Instant::now();
    emit(
        &o.on_progress,
        note(ProgressType::BatchStarted, format!("Loading file records for {}...", o.project_id)),
    );
    let records = store.load_all_file_records(&o.project_id)?;
    emit(
        &o.on_progress,
        note(
            ProgressType::BatchComplete,
            format!("Loaded {} records in {:.1}s", records.len(), started.elapsed().as_secs_f64()),
        ),
    );
    let sev = o.severity.as_str();
    emit(&o.on_progress, note(ProgressType::BatchStarted, format!("Filtering {sev} findings...")));
    let (mut total, mut already) = (0, 0);
    let mut items: Vec<(usize, usize)> = Vec::new();
    for (ri, r) in records.iter().enumerate() {
        for (fi, f) in r.findings.iter().enumerate() {
            if f.severity != o.severity {
                continue;
            }
            total += 1;
            if !o.force && f.triage.is_some() {
                already += 1;
                continue;
            }
            items.push((ri, fi));
        }
    }
    if let Some(l) = o.limit.filter(|l| *l > 0) {
        items.truncate(l);
    }
    emit(
        &o.on_progress,
        note(
            ProgressType::BatchComplete,
            format!(
                "{total} {sev} findings total, {already} already triaged, {} to process",
                items.len()
            ),
        ),
    );
    if items.is_empty() {
        emit(&o.on_progress, note(ProgressType::AllComplete, "No findings to triage".into()));
        return Ok(TriageOutcome::default());
    }

    // R1 records triage as a revalidate-type run with agent type "triage".
    let meta = create_run_meta(
        store.clock(),
        NewRun {
            project_id: &o.project_id,
            root_path: std::path::Path::new(&project.root_path),
            kind: RunType::Revalidate,
            scanner_config: None,
            processor_config: Some(ProcessorConfig {
                agent_type: "triage".into(),
                model: o.model.clone(),
                model_config: Default::default(),
                invocation_mode: None,
                source: None,
                extra: Default::default(),
            }),
            run_id: None,
        },
    )
    .map_err(|e| ProcessError::Invalid(e.to_string()))?;
    store.write_run_meta(&meta)?;

    let records: Vec<Mutex<FileRecord>> = records.into_iter().map(Mutex::new).collect();
    let batches: Vec<Vec<(usize, usize)>> =
        items.chunks(TRIAGE_BATCH_SIZE).map(<[_]>::to_vec).collect();
    let total_batches = batches.len();
    let next = Mutex::new(0usize);
    let tally = Mutex::new(Tally::default());
    let ctx = Ctx { o: &o, records: &records, info: &info, total: total_batches, tally: &tally };
    let worker = || async {
        loop {
            let idx = {
                let mut n = lock(&next);
                if *n >= total_batches {
                    return;
                }
                *n += 1;
                *n - 1
            };
            ctx.batch(&batches[idx], idx).await;
        }
    };
    let concurrency = o.concurrency.unwrap_or_else(default_concurrency).max(1);
    join_all((0..concurrency.min(total_batches)).map(|_| worker()).collect()).await;

    let mut out = tally.into_inner().unwrap_or_else(|e| e.into_inner()).out;
    let stats =
        RunStats { findings_revalidated: Some(Num::from(out.triaged)), ..Default::default() };
    store.complete_run(&o.project_id, &meta.run_id, RunPhase::Done, Some(&stats))?;
    emit(
        &o.on_progress,
        note(
            ProgressType::AllComplete,
            format!(
                "Triage complete: {} findings — P0:{} P1:{} P2:{} skip:{}",
                out.triaged, out.p0, out.p1, out.p2, out.skip
            ),
        ),
    );
    out.run_id = Some(meta.run_id);
    Ok(out)
}

struct Ctx<'a> {
    o: &'a TriageOptions,
    records: &'a [Mutex<FileRecord>],
    info: &'a str,
    total: usize,
    tally: &'a Mutex<Tally>,
}

impl Ctx<'_> {
    async fn batch(&self, batch: &[(usize, usize)], idx: usize) {
        let in_flight = {
            let mut t = lock(self.tally);
            t.in_flight += 1;
            t.in_flight
        };
        emit(
            &self.o.on_progress,
            note(
                ProgressType::BatchStarted,
                format!(
                    "Triaging batch {}/{} ({} findings, {in_flight} in flight)",
                    idx + 1,
                    self.total,
                    batch.len()
                ),
            ),
        );
        let prompt = {
            let held: Vec<(String, isonomic_audit_core::types::Finding)> = batch
                .iter()
                .map(|&(ri, fi)| {
                    let r = lock(&self.records[ri]);
                    (r.file_path.clone(), r.findings[fi].clone())
                })
                .collect();
            let items: Vec<TriageItem<'_>> =
                held.iter().map(|(p, f)| TriageItem { file_path: p, finding: f }).collect();
            build_triage_prompt(&items, self.info)
        };
        let result = self.run(batch, prompt).await;
        let mut t = lock(self.tally);
        t.in_flight -= 1;
        t.done += 1;
        let message = match result {
            Ok(counts) => {
                let [a, b, c, d] = counts.by_priority;
                format!(
                    "Batch {}/{}: {} triaged (P0:{a} P1:{b} P2:{c} skip:{d}) ({} in flight, {}/{} done)",
                    idx + 1,
                    self.total,
                    counts.parsed,
                    t.in_flight,
                    t.done,
                    self.total
                )
            }
            Err(e) => {
                t.out.failed_batches += 1;
                format!(
                    "Batch {}/{} failed: {e} ({} in flight, {}/{} done)",
                    idx + 1,
                    self.total,
                    t.in_flight,
                    t.done,
                    self.total
                )
            }
        };
        drop(t);
        emit(&self.o.on_progress, note(ProgressType::BatchComplete, message));
    }

    async fn run(&self, batch: &[(usize, usize)], prompt: String) -> Result<Counts, String> {
        let o = self.o;
        let reply = ask(o.client.as_ref(), prompt, o.call_timeout, o.cancel.clone())
            .await
            .map_err(|e| e.to_string())?;
        let verdicts = parse_triage_verdicts(&reply.text())?;
        let now = o.store.now_iso();
        let mut by_priority = [0usize; 4];
        for v in &verdicts {
            by_priority[match v.priority {
                Priority::P0 => 0,
                Priority::P1 => 1,
                Priority::P2 => 2,
                Priority::Skip => 3,
            }] += 1;
            let hit = batch
                .iter()
                .copied()
                .find(|&(ri, fi)| lock(&self.records[ri]).findings[fi].title == v.title);
            let Some((ri, fi)) = hit else { continue };
            lock(&self.records[ri]).findings[fi].triage = Some(Triage {
                priority: v.priority,
                exploitability: v.exploitability,
                impact: v.impact,
                reasoning: v.reasoning.clone(),
                triaged_at: now.clone(),
                model: o.model.clone(),
                extra: Default::default(),
            });
            let mut t = lock(self.tally);
            t.out.triaged += 1;
            match v.priority {
                Priority::P0 => t.out.p0 += 1,
                Priority::P1 => t.out.p1 += 1,
                Priority::P2 => t.out.p2 += 1,
                Priority::Skip => t.out.skip += 1,
            }
        }
        let dirty: BTreeSet<usize> = batch.iter().map(|&(ri, _)| ri).collect();
        for ri in dirty {
            let r = lock(&self.records[ri]);
            o.store.write_file_record(&r).map_err(|e| e.to_string())?;
        }
        Ok(Counts { parsed: verdicts.len(), by_priority })
    }
}

struct Counts {
    parsed: usize,
    by_priority: [usize; 4],
}
