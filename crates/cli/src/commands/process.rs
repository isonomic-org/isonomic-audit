// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `process`: port of the standard mode of R1's `commands/process.ts`.
//! Direct mode (`--diff`, `--files` and the rest) lands with Milestone 3.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use isonomic_audit_agent::investigator::{ChatInvestigator, LoopConfig};
use isonomic_audit_core::registry::{NoiseTier, ProgressKind};
use isonomic_audit_core::shutdown;
use isonomic_audit_model::{ClientConfig, build_client};
use isonomic_audit_pipeline::{
    Budgets, ProcessParams, ProcessProgress, ProgressType, Reinvestigate,
};
use serde_json::{Map, Value};

use crate::style::{BOLD, CYAN, DIM, GREEN, RED, RESET, YELLOW};
use crate::workspace::Workspace;

pub const THINKING_LEVELS: [&str; 5] = ["minimal", "low", "medium", "high", "xhigh"];

/// The flags, as parsed.
#[derive(Debug, Default)]
pub struct Options {
    pub project_id: Option<String>,
    pub run_id: Option<String>,
    pub model: Option<String>,
    pub max_turns: Option<u32>,
    pub thinking_level: Option<String>,
    /// `Some(None)`: bare `--reinvestigate`.
    pub reinvestigate: Option<Option<String>>,
    pub limit: Option<usize>,
    pub concurrency: Option<usize>,
    pub filter: Option<String>,
    pub batch_size: Option<usize>,
    pub root: Option<String>,
    pub manifest: Option<String>,
    pub only_slugs: Option<String>,
    pub skip_slugs: Option<String>,
    pub max_tokens: Option<u64>,
    pub max_cost_usd: Option<f64>,
    pub max_duration: Option<String>,
    pub replay: Option<String>,
}

fn parse_csv(v: Option<&str>) -> Vec<String> {
    v.map(|s| s.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect())
        .unwrap_or_default()
}

/// `90`, `90s`, `30m` or `2h`.
pub fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        _ => (s, 1),
    };
    let n: u64 = num.parse().ok().filter(|n| *n > 0).with_context(|| {
        format!(
            "--max-duration must be a positive number of seconds, or end in s, m or h, got \"{s}\""
        )
    })?;
    Ok(Duration::from_secs(n * mult))
}

fn reinvestigate(v: &Option<Option<String>>) -> Result<Reinvestigate> {
    Ok(match v {
        None => Reinvestigate::No,
        Some(None) => Reinvestigate::All,
        Some(Some(n)) => match n.parse::<u64>() {
            Ok(n) if n >= 1 => Reinvestigate::Marker(n),
            _ => bail!("--reinvestigate value must be a positive integer, got \"{n}\""),
        },
    })
}

fn log_progress(p: ProcessProgress) {
    let (b, r, d) = (BOLD(), RESET(), DIM());
    match p.kind {
        ProgressType::BatchStarted => eprintln!(
            "{b}Batch {}/{}{r}: {}",
            p.batch_index.unwrap_or(0) + 1,
            p.total_batches.unwrap_or(0),
            p.message
        ),
        ProgressType::AgentProgress => {
            let Some(ap) = p.agent_progress else { return };
            match ap.kind {
                ProgressKind::Started => eprintln!("  {}>{r} {}", GREEN(), ap.message),
                ProgressKind::Thinking => eprintln!("  {d}  {}{r}", ap.message),
                ProgressKind::ToolUse => eprintln!("  {}  tool:{r} {}", CYAN(), ap.message),
                ProgressKind::Complete => eprintln!("  {}  {}{r}", GREEN(), ap.message),
                ProgressKind::Error => eprintln!("  {}  {}{r}", RED(), ap.message),
            }
        }
        ProgressType::BatchComplete => eprintln!("  {}\n", p.message),
        ProgressType::AllComplete => eprintln!("  {d}{}{r}", p.message),
    }
}

/// Runs the command. Returns the process exit code.
pub fn run(o: Options) -> Result<i32> {
    let ws = Workspace::load()?;
    let project_id = ws.project_id(o.project_id.as_deref())?;
    let reinvestigate = reinvestigate(&o.reinvestigate)?;
    let only_slugs = parse_csv(o.only_slugs.as_deref());
    let skip_slugs = parse_csv(o.skip_slugs.as_deref());
    let max_duration = o.max_duration.as_deref().map(parse_duration).transpose()?;
    let project = ws.store.read_project_config(&project_id).with_context(|| {
        format!("project \"{project_id}\" has no data yet; run `isonomic-audit scan` first")
    })?;
    let root = o.root.clone().unwrap_or_else(|| project.root_path.clone());

    let audit = ws.config.as_ref().map(|c| &c.config);
    let ai = audit.map(|c| c.ai.clone()).unwrap_or_default();
    let model = o
        .model
        .clone()
        .or_else(|| audit.and_then(|c| c.default_model.clone()))
        .or_else(|| (!ai.model.is_empty()).then(|| ai.model.clone()))
        .context("no model configured: pass --model or set ai.model in audit.toml")?;
    let thinking =
        o.thinking_level.clone().or_else(|| audit.and_then(|c| c.default_thinking_level.clone()));
    let mut config = Map::new();
    config.insert("model".into(), Value::String(model.clone()));
    if let Some(n) = o.max_turns {
        config.insert("maxTurns".into(), Value::from(n));
    }
    if let Some(t) = &thinking {
        if !THINKING_LEVELS.contains(&t.as_str()) {
            bail!("--thinking-level must be one of {}, got \"{t}\"", THINKING_LEVELS.join(", "));
        }
        config.insert("thinkingLevel".into(), Value::String(t.clone()));
    }

    let client = build_client(
        &ai,
        &ClientConfig {
            model: Some(model.clone()),
            replay_file: o.replay.as_ref().map(PathBuf::from),
            context_tokens: None,
        },
    )?;
    let debug_store = Arc::clone(&ws.store);
    let investigator = ChatInvestigator::new(client, LoopConfig::default())
        .with_debug_dir(move |pid| debug_store.root().debug_dir(pid).ok());

    let decl = ws.config.as_ref().and_then(|c| c.find_project(&project_id).cloned());
    let matchers = crate::commands::scan::registry(&ws, std::path::Path::new(&root))?;
    let tiers: std::collections::HashMap<String, NoiseTier> =
        matchers.iter().map(|m| (m.slug().to_owned(), m.noise_tier())).collect();

    let (b, r, y) = (BOLD(), RESET(), YELLOW());
    eprintln!("{b}Processing{r} project {b}{project_id}{r}");
    eprintln!("  Agent: isonomic ({model})");
    eprintln!("  Root: {root}{}", if o.root.is_some() { " (override)" } else { "" });
    if let Some(m) = &o.manifest {
        eprintln!("  Manifest: {m}");
    }
    if let Some(id) = &o.run_id {
        eprintln!("  Resuming run: {id}");
    }
    if let Some(c) = o.concurrency.filter(|c| *c > 1) {
        eprintln!("  Concurrency: {c} batches in parallel");
    }
    match reinvestigate {
        Reinvestigate::All => eprintln!("  {y}Re-investigating all files (--reinvestigate){r}"),
        Reinvestigate::Marker(n) => {
            eprintln!("  {y}Re-investigating files not yet done in wave {n}{r}")
        }
        Reinvestigate::No => {}
    }
    if !only_slugs.is_empty() {
        eprintln!("  Only slugs: {}", only_slugs.join(", "));
    }
    if !skip_slugs.is_empty() {
        eprintln!("  Skip slugs: {}", skip_slugs.join(", "));
    }
    eprintln!();

    let mut p = ProcessParams::new(Arc::clone(&ws.store), &project_id, Arc::new(investigator));
    p.run_id = o.run_id.clone();
    p.model = model;
    p.config = config;
    p.reinvestigate = reinvestigate;
    p.limit = o.limit;
    p.concurrency = o.concurrency;
    p.filter = o.filter.clone();
    p.batch_size = o.batch_size;
    p.root_override = o.root.as_ref().map(PathBuf::from);
    p.manifest_path = o.manifest.as_ref().map(PathBuf::from);
    p.only_slugs = only_slugs;
    p.skip_slugs = skip_slugs;
    p.project_info = decl.as_ref().and_then(|d| d.info_markdown.clone());
    p.priority_paths = decl.as_ref().and_then(|d| d.priority_paths.clone()).unwrap_or_default();
    p.prompt_append = decl.as_ref().and_then(|d| d.prompt_append.clone());
    p.noise_tier = Arc::new(move |s| tiers.get(s).copied().unwrap_or(NoiseTier::Normal));
    p.budgets = Budgets { max_cost_usd: o.max_cost_usd, max_tokens: o.max_tokens, max_duration };
    p.on_progress = Some(Arc::new(log_progress));

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let result = rt.block_on(async {
        tokio::select! {
            r = isonomic_audit_pipeline::process(p) => Ok(r),
            sig = interrupted() => Err(sig),
        }
    });
    let out = match result {
        Ok(r) => r?,
        Err(sigterm) => {
            // Mark the run `error` so its claims free at once; re-run resumes.
            shutdown::flush();
            eprintln!("{}Interrupted.{r} The run is marked error; re-run to resume.", RED());
            return Ok(shutdown::signal_exit_code(sigterm));
        }
    };

    for w in &out.warnings {
        eprintln!("{y}{w}{r}");
    }
    eprintln!("{}Processing complete.{r} Run: {b}{}{r}", GREEN(), out.run_id);
    eprintln!("  Analyses: {}", out.analysis_count);
    eprintln!("  Findings: {}", out.finding_count);
    if out.error_batch_count > 0 {
        eprintln!("  {}Errored batches: {}{r}", RED(), out.error_batch_count);
    }
    if let Some((limit, actual)) = out.cost_limit_reached {
        eprintln!("  {y}Stopped at the cost limit: ${actual:.2} of ${limit:.2}{r}");
    }
    if let Some((limit, actual)) = out.token_limit_reached {
        eprintln!("  {y}Stopped at the token limit: {actual} of {limit} tokens{r}");
    }
    if let Some(d) = out.duration_limit_reached {
        eprintln!("  {y}Stopped at the duration limit ({}s){r}", d.as_secs());
    }
    eprintln!();
    if let Some(q) = &out.quota_exhausted {
        eprintln!("{}Isonomic AI quota exhausted:{r} {q}", RED());
        eprintln!(
            "{}Claimed files were returned to pending; re-run once the quota resets.{r}",
            DIM()
        );
        return Ok(1);
    }
    if out.error_batch_count == 0 {
        eprintln!("Next:");
        eprintln!("{}isonomic-audit report --project-id {project_id}{r}", DIM());
        return Ok(0);
    }
    eprintln!(
        "{}{} batch(es) errored — exiting 1 (agent failure, not a clean review).{r}",
        RED(),
        out.error_batch_count
    );
    eprintln!(
        "{}Files in those batches were marked status=error and will be retried on the next run.{r}",
        DIM()
    );
    Ok(1)
}

/// Resolves on SIGINT or SIGTERM; `true` for SIGTERM.
async fn interrupted() -> bool {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut int), Ok(mut term)) =
            (signal(SignalKind::interrupt()), signal(SignalKind::terminate()))
        else {
            return std::future::pending().await;
        };
        tokio::select! {
            _ = int.recv() => false,
            _ = term.recv() => true,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        false
    }
}
