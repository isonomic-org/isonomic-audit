// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `process`: port of R1's `process()` in `processor/src/index.ts`.
//!
//! Creates or resumes a run, selects and orders the work, claims it under
//! the project mutex, batches it, and runs the investigator over the
//! batches with bounded concurrency. Results merge into the records
//! additively; a batch that fails marks its files `error`. A quota stop or
//! a budget stop cancels in-flight batches, launches no more, and returns
//! claimed but unlaunched files to `pending`.
//!
//! Not ported: R1's content-filter brake and per-file retry. That reacts
//! to a provider's content-filter refusal, which the Isonomic AI API does
//! not classify (spec 3, model route).

mod batches;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use isonomic_audit_agent::prompt::{
    AssembleParams, L2_HIGHLIGHT, Lens, PROMPT_VERSION, assemble_prompt, batch_slugs,
    builtin_lenses, language_for_file, languages_for_batch,
};
use isonomic_audit_core::config::{LensScope, ProjectLocalConfig};
use isonomic_audit_core::registry::{AgentProgress, CancelToken, Investigator, NoiseTier};
use isonomic_audit_core::run::{NewRun, create_run_meta, default_concurrency};
use isonomic_audit_core::shutdown::register_active_run;
use isonomic_audit_core::types::{
    FileRecord, InvocationMode, ProcessorConfig, RunPhase, RunStats, RunType,
};
use isonomic_audit_core::{Num, Store, StoreError};
use isonomic_audit_scanner::tech::read_tech_json;
use isonomic_audit_sol::chains::foundry_chains;
use serde_json::{Map, Value};

use crate::batch::{DEFAULT_BATCH_SIZE, batch_candidates};
use crate::files::DiffBase;
pub use crate::select::Reinvestigate;
use crate::select::{Selection, narrow, select_work};

/// R1's `ProcessProgress.type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressType {
    BatchStarted,
    BatchComplete,
    AgentProgress,
    AllComplete,
}

impl ProgressType {
    pub fn as_str(self) -> &'static str {
        match self {
            ProgressType::BatchStarted => "batch_started",
            ProgressType::BatchComplete => "batch_complete",
            ProgressType::AgentProgress => "agent_progress",
            ProgressType::AllComplete => "all_complete",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProcessProgress {
    pub kind: ProgressType,
    pub message: String,
    pub batch_index: Option<usize>,
    pub total_batches: Option<usize>,
    pub agent_progress: Option<AgentProgress>,
}

pub type ProgressFn = Arc<dyn Fn(ProcessProgress) + Send + Sync>;
pub type EnrichFn = Arc<dyn Fn(&mut FileRecord, &Path) -> Result<(), String> + Send + Sync>;

/// Spend limits. Each stops new batches once reached and cancels the
/// batches in flight. `max_cost_usd` is R1's; the others are Isonomic
/// additions (spec 5.5).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Budgets {
    pub max_cost_usd: Option<f64>,
    /// Input plus output tokens across the run; works before prices exist.
    pub max_tokens: Option<u64>,
    /// Wall-clock limit on the batch phase.
    pub max_duration: Option<Duration>,
}

pub struct ProcessParams {
    pub store: Arc<Store>,
    pub project_id: String,
    /// Resume this run.
    pub run_id: Option<String>,
    /// ID for a new run (ignored when `run_id` resumes one).
    pub new_run_id: Option<String>,
    pub investigator: Arc<dyn Investigator>,
    /// The model name recorded on the run and each analysis.
    pub model: String,
    /// Passed to the investigator and recorded as `modelConfig`, with
    /// `promptVersion` added.
    pub config: Map<String, Value>,
    /// Used verbatim (plus `promptAppend`) instead of the assembled prompt.
    pub prompt_template: Option<String>,
    pub reinvestigate: Reinvestigate,
    pub limit: Option<usize>,
    pub concurrency: Option<usize>,
    pub filter: Option<String>,
    pub batch_size: Option<usize>,
    pub root_override: Option<PathBuf>,
    /// A JSON array of exact file paths.
    pub manifest_path: Option<PathBuf>,
    pub only_slugs: Vec<String>,
    pub skip_slugs: Vec<String>,
    /// Direct mode: these files, whatever their status.
    pub file_paths: Option<Vec<String>>,
    /// Origin label for direct mode, such as `git-diff:origin/main`.
    pub source: Option<String>,
    /// Repo context; `None` reads `data/<id>/INFO.md`.
    pub project_info: Option<String>,
    /// Declared defaults; the project's `config.json` overrides them.
    pub priority_paths: Vec<String>,
    pub prompt_append: Option<String>,
    pub noise_tier: Arc<dyn Fn(&str) -> NoiseTier + Send + Sync>,
    /// Runs on each analyzed record before it is written (R1's
    /// `enrichFileRecord`); a failure is logged and ignored.
    pub enrich: Option<EnrichFn>,
    pub budgets: Budgets,
    /// Which files get lens passes on top of the default pass. `Changed`
    /// means the direct-mode file list; a standard run has none.
    pub lenses: LensScope,
    /// The lenses to choose from; the built-in catalog by default.
    pub lens_catalog: Vec<Lens>,
    /// The project's `specDocs`, root-relative: what a lens that requires
    /// `spec-docs` is given. None listed or none readable: it does not run.
    pub spec_docs: Vec<String>,
    /// `[sol] chains`: the chains the contracts deploy to. `None` reads
    /// them from the project's `foundry.toml` files instead. An L2 among
    /// them adds the L2 highlight to Solidity batches.
    pub l2_chains: Option<Vec<String>>,
    /// Set for a run over a diff (direct mode's `--diff*`): its changed
    /// Solidity files get the lenses that require `changed-contract`.
    pub diff_base: Option<DiffBase>,
    /// Cancels in-flight work and stops new batches.
    pub cancel: CancelToken,
    pub on_progress: Option<ProgressFn>,
    /// How often claims are renewed while batches run.
    pub heartbeat: Duration,
}

impl ProcessParams {
    /// Defaults for everything but the store, project and investigator.
    pub fn new(store: Arc<Store>, project_id: &str, investigator: Arc<dyn Investigator>) -> Self {
        ProcessParams {
            store,
            project_id: project_id.to_owned(),
            run_id: None,
            new_run_id: None,
            model: investigator.agent_type().to_owned(),
            investigator,
            config: Map::new(),
            prompt_template: None,
            reinvestigate: Reinvestigate::No,
            limit: None,
            concurrency: None,
            filter: None,
            batch_size: None,
            root_override: None,
            manifest_path: None,
            only_slugs: Vec::new(),
            skip_slugs: Vec::new(),
            file_paths: None,
            source: None,
            project_info: None,
            priority_paths: Vec::new(),
            prompt_append: None,
            noise_tier: Arc::new(|_| NoiseTier::Normal),
            enrich: None,
            budgets: Budgets::default(),
            lenses: LensScope::None,
            lens_catalog: builtin_lenses().to_vec(),
            spec_docs: Vec::new(),
            l2_chains: None,
            diff_base: None,
            cancel: CancelToken::new(),
            on_progress: None,
            heartbeat: Duration::from_secs(5 * 60),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProcessOutcome {
    pub run_id: String,
    /// Default-pass analyses, one per file.
    pub analysis_count: usize,
    /// Lens-pass analyses, one per file and lens.
    pub lens_pass_count: usize,
    /// Context-building passes the model ran, one per Solidity file with
    /// lens passes whose context was not cached.
    pub context_pass_count: usize,
    /// Files whose context came from the cache.
    pub context_cache_hits: usize,
    /// Net-new findings only, from every pass.
    pub finding_count: usize,
    /// Batches whose investigator failed; CI gates on this.
    pub error_batch_count: usize,
    pub quota_exhausted: Option<String>,
    pub total_cost_usd: Option<f64>,
    pub total_tokens: u64,
    /// (limit, actual)
    pub cost_limit_reached: Option<(f64, f64)>,
    pub token_limit_reached: Option<(u64, u64)>,
    pub duration_limit_reached: Option<Duration>,
    /// Direct-mode paths that had no record, and similar notices.
    pub warnings: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ProcessError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("{0}")]
    Invalid(String),
}

pub(crate) fn emit(on: &Option<ProgressFn>, p: ProcessProgress) {
    if let Some(f) = on
        && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(p))).is_err()
    {
        eprintln!("[isonomic-audit] progress callback panicked");
    }
}

fn all_complete(message: String) -> ProcessProgress {
    ProcessProgress {
        kind: ProgressType::AllComplete,
        message,
        batch_index: None,
        total_batches: None,
        agent_progress: None,
    }
}

/// The chains the `foundry.toml` files of the record's Solidity projects
/// name (`isonomic_audit_sol::chains`), read once per run.
async fn detect_chains(root: &Path, all: &[FileRecord]) -> Vec<String> {
    let files: Vec<String> = all
        .iter()
        .filter(|r| language_for_file(&r.file_path) == Some("solidity"))
        .map(|r| r.file_path.clone())
        .collect();
    let root = root.to_owned();
    tokio::task::spawn_blocking(move || foundry_chains(&root, &files)).await.unwrap_or_default()
}

pub(crate) fn read_manifest(path: &Path) -> Result<HashSet<String>, ProcessError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ProcessError::Invalid(format!("{}: {e}", path.display())))?;
    let raw: Value = serde_json::from_str(&text)
        .map_err(|e| ProcessError::Invalid(format!("{}: {e}", path.display())))?;
    let Value::Array(items) = raw else {
        return Err(ProcessError::Invalid("Manifest must be a JSON array of file paths".into()));
    };
    Ok(items.into_iter().filter_map(|v| v.as_str().map(str::to_owned)).collect())
}

/// The per-batch prompt: the custom template plus `promptAppend`, or the
/// assembly from core, tech highlights and slug notes.
pub(crate) struct Prompts {
    custom: Option<String>,
    pub(crate) priority_paths: Vec<String>,
    detected_tags: Vec<String>,
    project_info: String,
    prompt_append: Option<String>,
    /// Set once the run's records are loaded.
    l2_chains: Vec<String>,
}

impl Prompts {
    /// The prompt for `batch`. When it carries the L2 highlight, `config`
    /// (the pass's `modelConfig`) records the chains as `l2Chains`.
    pub(crate) fn build(&self, batch: &[FileRecord], config: &mut Map<String, Value>) -> String {
        if let Some(t) = &self.custom {
            return match &self.prompt_append {
                Some(a) if !a.is_empty() => format!("{t}\n{a}"),
                _ => t.clone(),
            };
        }
        let slugs = batch_slugs(batch);
        let paths: Vec<&str> = batch.iter().map(|r| r.file_path.as_str()).collect();
        let langs = languages_for_batch(&paths);
        let a = assemble_prompt(&AssembleParams {
            detected_tags: &self.detected_tags,
            batch_slugs: &slugs,
            batch_languages: Some(&langs),
            project_info: Some(&self.project_info),
            prompt_append: self.prompt_append.as_deref(),
            l2_chains: &self.l2_chains,
        });
        if a.meta.included_tags.contains(&L2_HIGHLIGHT.tag) {
            let names = self.l2_chains.iter().map(|c| Value::String(c.clone())).collect();
            config.insert("l2Chains".into(), Value::Array(names));
        }
        a.prompt
    }

    /// INFO.md goes to the investigator only with a custom template; the
    /// assembled prompt already carries it.
    pub(crate) fn info_for_agent(&self) -> &str {
        if self.custom.is_some() { &self.project_info } else { "" }
    }
}

/// Runs `process`. Errors before the batch phase mark the run `error`.
pub async fn process(p: ProcessParams) -> Result<ProcessOutcome, ProcessError> {
    let store = Arc::clone(&p.store);
    let project = store.read_project_config(&p.project_id)?;
    let root = match &p.root_override {
        Some(r) => std::path::absolute(r).unwrap_or_else(|_| r.clone()),
        None => PathBuf::from(&project.root_path),
    };
    if !root.exists() {
        let from = if p.root_override.is_some() {
            "--root".to_owned()
        } else {
            format!("data/{}/project.json:rootPath", p.project_id)
        };
        return Err(ProcessError::Invalid(format!(
            "Project root does not exist: {}\n  (came from {from})\n  Re-scan with the correct path: \
             isonomic-audit scan --project-id {} --root <correct-path>",
            root.display(),
            p.project_id
        )));
    }
    let manifest = p.manifest_path.as_deref().map(read_manifest).transpose()?;
    let data_dir = store.root().data_dir(&p.project_id).map_err(StoreError::from)?;
    let project_info = p
        .project_info
        .clone()
        .unwrap_or_else(|| std::fs::read_to_string(data_dir.join("INFO.md")).unwrap_or_default());
    let local = ProjectLocalConfig::read(&data_dir);
    let priority_paths = local.priority_paths.unwrap_or_else(|| p.priority_paths.clone());
    let mut prompts = Prompts {
        custom: p.prompt_template.clone(),
        priority_paths,
        detected_tags: read_tech_json(store.root(), &p.project_id)
            .map(|t| t.tags)
            .unwrap_or_default(),
        project_info,
        prompt_append: local.prompt_append.or_else(|| p.prompt_append.clone()),
        l2_chains: Vec::new(),
    };
    let agent_type = p.investigator.agent_type().to_owned();
    let mut config = p.config.clone();
    config.insert("promptVersion".into(), Value::String(PROMPT_VERSION.into()));

    // Create or resume the run.
    let run_id = match &p.run_id {
        Some(id) => {
            let existing = store.read_run_meta(&p.project_id, id)?;
            if existing.phase == RunPhase::Done {
                emit(&p.on_progress, all_complete(format!("Run {id} already completed")));
                return Ok(ProcessOutcome { run_id: id.clone(), ..Default::default() });
            }
            id.clone()
        }
        None => {
            let direct = p.file_paths.is_some();
            let meta = create_run_meta(
                store.clock(),
                NewRun {
                    project_id: &p.project_id,
                    root_path: &root,
                    kind: RunType::Process,
                    scanner_config: None,
                    processor_config: Some(ProcessorConfig {
                        agent_type: agent_type.clone(),
                        model: p.model.clone(),
                        model_config: config.clone(),
                        invocation_mode: Some(if direct {
                            InvocationMode::Direct
                        } else {
                            InvocationMode::Scan
                        }),
                        source: if direct { p.source.clone() } else { None },
                        extra: Default::default(),
                    }),
                    run_id: p.new_run_id.clone(),
                },
            )
            .map_err(|e| ProcessError::Invalid(e.to_string()))?;
            store.write_run_meta(&meta)?;
            meta.run_id
        }
    };

    // An interruption marks the run `error` so its claims free at once.
    let _active = register_active_run(Arc::clone(&store), &p.project_id, &run_id);
    let body = run_body(&p, &store, &run_id, &root, &mut prompts, config, manifest.as_ref()).await;
    if body.is_err() {
        let _ = store.complete_run(&p.project_id, &run_id, RunPhase::Error, None);
    }
    body
}

#[allow(clippy::too_many_arguments)]
async fn run_body(
    p: &ProcessParams,
    store: &Arc<Store>,
    run_id: &str,
    root: &Path,
    prompts: &mut Prompts,
    config: Map<String, Value>,
    manifest: Option<&HashSet<String>>,
) -> Result<ProcessOutcome, ProcessError> {
    let agent_type = p.investigator.agent_type().to_owned();
    let all = store.load_all_file_records(&p.project_id)?;
    prompts.l2_chains = match &p.l2_chains {
        Some(chains) => chains.clone(),
        None => detect_chains(root, &all).await,
    };
    let claimable = |r: &FileRecord, id: &str| store.is_claimable(r, id);
    let (selected, missing) = select_work(
        all,
        &Selection {
            run_id,
            agent_type: &agent_type,
            reinvestigate: p.reinvestigate,
            file_paths: p.file_paths.as_deref(),
            manifest,
            only_slugs: &p.only_slugs,
            skip_slugs: &p.skip_slugs,
            priority_paths: &prompts.priority_paths,
            noise_tier: p.noise_tier.as_ref(),
            claimable: &claimable,
        },
    );
    let mut warnings = Vec::new();
    if !missing.is_empty() {
        let shown: Vec<&str> = missing.iter().take(5).map(String::as_str).collect();
        warnings.push(format!(
            "[isonomic-audit] process: {} file(s) had no file record and were skipped: {}{}",
            missing.len(),
            shown.join(", "),
            if missing.len() > 5 { "…" } else { "" }
        ));
    }
    let done_empty = |message: &str| -> Result<ProcessOutcome, ProcessError> {
        emit(&p.on_progress, all_complete(message.to_owned()));
        let stats = RunStats { files_processed: Some(Num::from(0u32)), ..Default::default() };
        store.complete_run(&p.project_id, run_id, RunPhase::Done, Some(&stats))?;
        Ok(ProcessOutcome {
            run_id: run_id.to_owned(),
            warnings: warnings.clone(),
            ..Default::default()
        })
    };
    if selected.is_empty() {
        return done_empty("No files to process");
    }
    let to_process = narrow(selected, p.filter.as_deref(), p.limit);

    // Claim under the project mutex; the work runs outside it.
    let force = p.reinvestigate.is_set() || p.file_paths.is_some();
    let claimed = {
        let store = Arc::clone(store);
        let (pid, rid) = (p.project_id.clone(), run_id.to_owned());
        tokio::task::spawn_blocking(move || store.claim(&pid, &rid, &to_process, force))
            .await
            .map_err(|e| ProcessError::Invalid(format!("claim task failed: {e}")))??
    };
    if claimed.is_empty() {
        return done_empty("Nothing to claim — another run owned every candidate file.");
    }

    let batches = batch_candidates(claimed, p.batch_size.unwrap_or(DEFAULT_BATCH_SIZE));
    let concurrency = p.concurrency.unwrap_or_else(default_concurrency).max(1);
    let mut outcome =
        batches::run_batches(p, store, run_id, root, prompts, config, batches, concurrency).await?;
    outcome.warnings.splice(0..0, warnings);
    Ok(outcome)
}
