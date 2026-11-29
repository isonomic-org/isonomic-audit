// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! One batch's passes. The default pass investigates the batch with the
//! assembled prompt, as R1 does. Then each lens that applies to some of
//! the batch's files (spec 5.10) runs one more pass over just those files,
//! with its fragment appended to the prompt and its name in the pass's
//! `modelConfig.lens`. Every pass merges additively: findings are appended
//! (one with the slug and title of a finding already on the record is not
//! added again) and each pass adds its own analysis entry.
//!
//! A file with lens passes to come stays claimed (`processing`) until its
//! last pass; it is then marked `analyzed`. A pass that fails, or a run
//! stopped between passes, fails the batch and its unfinished files are
//! marked `error`, findings kept, so the next run takes them again. The
//! `--reinvestigate N` marker goes on a file's entries only once its last
//! pass is done, so a file whose passes did not all finish is taken again
//! by a run with the same marker.
//!
//! A file another run takes over while a pass runs is finished at once,
//! as without lenses, and gets no further pass.
//!
//! Between the default pass and the lens passes, each Solidity file with
//! a lens pass to come gets its context (`context.rs`), and every lens
//! pass over it carries that context ahead of the lens. A lens that
//! requires `spec-docs` also carries the spec documents, and one that
//! requires `changed-contract` the change's blast radius (`extras.rs`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use isonomic_audit_agent::prompt::lens_facts::{CHANGED_CONTRACT, SPEC_DOCS};
use isonomic_audit_agent::prompt::{Lens, LensAttachments, lens_prompt_with};
use isonomic_audit_core::Num;
use isonomic_audit_core::config::LensScope;
use isonomic_audit_core::merge::append_new_findings;
use isonomic_audit_core::registry::{
    AgentProgress, InvestigateError, InvestigateOutput, InvestigateParams,
};
use isonomic_audit_core::types::{AnalysisEntry, AnalysisPhase, FileRecord, FileStatus, Usage};
use serde_json::{Map, Value};

use super::super::{ProcessProgress, ProgressType, Reinvestigate, emit};
use super::facts::Facts;
use super::{BatchError, Shared, lock};

impl Shared<'_> {
    /// Whether `lens` applies to `r` by scope, tech and language.
    fn lens_applies(&self, lens: &Lens, r: &FileRecord) -> bool {
        let in_scope = match self.p.lenses {
            LensScope::None => false,
            LensScope::All => true,
            LensScope::Changed => self.changed.as_ref().is_some_and(|c| c.contains(&r.file_path)),
        };
        in_scope && lens.applies(&self.prompts.detected_tags, &r.file_path)
    }

    /// The facts of the batch's files that some lens requires something
    /// of. Reading sources is blocking work, so it runs off the async
    /// workers and stops early once the run is cancelled.
    async fn batch_facts(&self, batch: &[FileRecord]) -> HashMap<String, Facts> {
        let files: Vec<String> = batch
            .iter()
            .filter(|r| {
                self.p
                    .lens_catalog
                    .iter()
                    .any(|l| !l.requires.is_empty() && self.lens_applies(l, r))
            })
            .map(|r| r.file_path.clone())
            .collect();
        if files.is_empty() {
            return HashMap::new();
        }
        let (cache, root, cancel) =
            (Arc::clone(&self.facts), self.root.to_owned(), self.cancel.clone());
        let mut found: HashMap<String, Facts> = tokio::task::spawn_blocking(move || {
            files
                .into_iter()
                .take_while(|_| !cancel.is_cancelled())
                .map(|f| {
                    let facts = cache.of(&root, &f);
                    (f, facts)
                })
                .collect()
        })
        .await
        .unwrap_or_default();
        // What the run, not the file's text, decides.
        for (file, facts) in &mut found {
            if !self.spec_docs.is_empty() {
                facts.insert(SPEC_DOCS);
            }
            if self.is_changed_contract(file) {
                facts.insert(CHANGED_CONTRACT);
            }
        }
        found
    }

    /// The blast-radius text for a lens pass's files (blocking work, off
    /// the async workers).
    async fn blast_radius(&self, files: Vec<String>) -> Option<String> {
        let blast = Arc::clone(self.blast.as_ref()?);
        let (root, cancel) = (self.root.to_owned(), self.cancel.clone());
        tokio::task::spawn_blocking(move || blast.render(&root, &files, &cancel))
            .await
            .ok()
            .flatten()
    }

    /// The lenses that run on this batch, each with the files it runs on:
    /// in scope, of the lens's tech and language, with what it requires.
    fn lens_plan(
        &self,
        batch: &[FileRecord],
        facts: &HashMap<String, Facts>,
    ) -> Vec<(&Lens, HashSet<String>)> {
        let mut plan: Vec<(&Lens, HashSet<String>)> = Vec::new();
        for lens in &self.p.lens_catalog {
            let files: HashSet<String> = batch
                .iter()
                .filter(|r| self.lens_applies(lens, r))
                .filter(|r| {
                    lens.requires.is_empty()
                        || facts
                            .get(&r.file_path)
                            .is_some_and(|f| lens.requirements_met(|req| f.contains(req)))
                })
                .map(|r| r.file_path.clone())
                .collect();
            if !files.is_empty() {
                plan.push((lens, files));
            }
        }
        plan
    }

    async fn call(
        &self,
        batch: &[FileRecord],
        prompt_template: String,
        config: Map<String, Value>,
        i: usize,
    ) -> Result<InvestigateOutput, BatchError> {
        let p = self.p;
        let sink = |ap: AgentProgress| {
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
        p.investigator
            .investigate(InvestigateParams {
                batch,
                project_root: self.root.to_path_buf(),
                prompt_template,
                project_info: self.prompts.info_for_agent().to_owned(),
                config,
                cancel: self.cancel.clone(),
                project_id: p.project_id.clone(),
                on_progress: &sink,
                tokens: self.tokens.clone(),
            })
            .await
            .map_err(BatchError::Agent)
    }

    /// Merges one pass's results for the files in `wanted` into the
    /// batch's records and writes them. A file in `open` stays claimed
    /// unless another run has taken it over; the others are finished.
    /// Returns how many files were written.
    fn merge(
        &self,
        batch: &mut [FileRecord],
        out: &InvestigateOutput,
        config: &Map<String, Value>,
        wanted: &HashSet<String>,
        open: &HashSet<String>,
    ) -> Result<usize, BatchError> {
        let p = self.p;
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
        let n = out.results.iter().filter(|r| wanted.contains(&r.file_path)).count().max(1) as f64;
        let usage = meta.usage.as_ref().map(|u| Usage {
            input_tokens: Num(u.input_tokens.get() / n),
            output_tokens: Num(u.output_tokens.get() / n),
            cache_read_input_tokens: Num(u.cache_read_input_tokens.get() / n),
            cache_creation_input_tokens: Num(u.cache_creation_input_tokens.get() / n),
            extra: u.extra.clone(),
        });
        let mut written = 0;
        for res in out.results.iter().filter(|r| wanted.contains(&r.file_path)) {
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
                model_config: config.clone(),
                agent_session_id: meta.agent_session_id.clone(),
                finding_count: Num::from(added),
                num_turns: meta.num_turns.map(|t| Num(t / n)),
                phase: Some(AnalysisPhase::Process),
                cost_usd: meta.cost_usd.map(|c| Num(c / n)),
                usage: usage.clone(),
                refusal: meta.refusal.clone(),
                // Set by `finish`, once the file's last pass is done.
                reinvestigate_marker: None,
                extra: Default::default(),
            });
            if open.contains(&record.file_path) && !self.is_lost(&record.file_path) {
                self.write(record).map_err(BatchError::Store)?;
            } else {
                self.finish(record)?;
            }
            written += 1;
            lock(&self.t).findings += added; // net-new only
        }
        Ok(written)
    }

    /// Marks a file analyzed, puts the reinvestigate marker on this run's
    /// entries for it, runs the enrich hook, and writes it.
    fn finish(&self, record: &mut FileRecord) -> Result<(), BatchError> {
        if let Reinvestigate::Marker(m) = self.p.reinvestigate {
            for h in record.analysis_history.iter_mut().filter(|h| {
                h.run_id == self.run_id
                    && h.phase == Some(AnalysisPhase::Process)
                    && h.reinvestigate_marker.is_none()
            }) {
                h.reinvestigate_marker = Some(Num::from(m));
            }
        }
        record.status = FileStatus::Analyzed;
        record.locked_by_run_id = None;
        record.locked_at = None;
        if let Some(enrich) = &self.p.enrich
            && let Err(e) = enrich(record, self.root)
        {
            eprintln!("[isonomic-audit] enrich failed for {}: {e}", record.file_path);
        }
        self.write(record).map_err(BatchError::Store)
    }

    /// Files of `batch` in `wanted` that `out` left out are marked `error`.
    fn release_missing(
        &self,
        batch: &mut [FileRecord],
        out: &InvestigateOutput,
        wanted: &HashSet<String>,
    ) -> Result<(), BatchError> {
        for record in batch.iter_mut() {
            if wanted.contains(&record.file_path)
                && !out.results.iter().any(|r| r.file_path == record.file_path)
            {
                self.release(record, FileStatus::Error).map_err(BatchError::Store)?;
            }
        }
        Ok(())
    }

    /// Runs every pass over `batch` and persists the results. Returns the
    /// default pass's analysis count and the findings all passes reported.
    pub(super) async fn investigate(
        &self,
        batch: &mut [FileRecord],
        i: usize,
    ) -> Result<(usize, usize), BatchError> {
        let facts = self.batch_facts(batch).await;
        let plan = self.lens_plan(batch, &facts);
        let open: HashSet<String> = plan.iter().flat_map(|(_, f)| f.iter().cloned()).collect();
        let out = self.call(batch, self.prompts.build(batch), self.config.clone(), i).await?;
        let all: HashSet<String> = batch.iter().map(|r| r.file_path.clone()).collect();
        let written = self.merge(batch, &out, &self.config, &all, &open)?;
        lock(&self.t).analyses += written;
        self.release_missing(batch, &out, &all)?;
        let mut reported: usize = out.results.iter().map(|r| r.findings.len()).sum();
        let contexts = self.contexts(batch, &plan).await?;

        for (lens, files) in &plan {
            // Only files the earlier passes reported on are still claimed;
            // one another run has taken over is that run's now.
            let sub: Vec<FileRecord> = batch
                .iter()
                .filter(|r| files.contains(&r.file_path) && r.status == FileStatus::Processing)
                .filter(|r| !self.is_lost(&r.file_path))
                .cloned()
                .collect();
            if sub.is_empty() {
                continue;
            }
            self.check_limits();
            if self.cancel.is_cancelled() {
                return Err(BatchError::Agent(InvestigateError::Cancelled));
            }
            let mut config = self.config.clone();
            config.insert("lens".into(), Value::String(lens.name.clone()));
            let paths: Vec<String> = sub.iter().map(|r| r.file_path.clone()).collect();
            let with_context: Vec<(String, String)> = paths
                .iter()
                .filter_map(|f| contexts.get(f).map(|c| (f.clone(), c.clone())))
                .collect();
            let blast = if lens.requires.iter().any(|r| r == CHANGED_CONTRACT) {
                self.blast_radius(paths).await
            } else {
                None
            };
            let attached = LensAttachments {
                contexts: &with_context,
                spec_docs: &self.spec_docs,
                blast_radius: blast.as_deref(),
            };
            let prompt = lens_prompt_with(&self.prompts.build(&sub), lens, &attached);
            let out = self.call(&sub, prompt, config.clone(), i).await?;
            let wanted: HashSet<String> = sub.iter().map(|r| r.file_path.clone()).collect();
            let written = self.merge(batch, &out, &config, &wanted, &open)?;
            lock(&self.t).lens_passes += written;
            self.release_missing(batch, &out, &wanted)?;
            let got = out.results.iter().filter(|r| wanted.contains(&r.file_path));
            reported += got.map(|r| r.findings.len()).sum::<usize>();
        }

        for record in batch.iter_mut() {
            if record.status == FileStatus::Processing
                && open.contains(&record.file_path)
                && !self.is_lost(&record.file_path)
            {
                self.finish(record)?;
            }
        }
        Ok((out.results.len(), reported))
    }
}
