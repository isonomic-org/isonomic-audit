// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `process`: port of R1's `commands/process.ts`. Standard mode is here;
//! direct mode (`--diff`, `--files` and the rest) is in `direct.rs`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use isonomic_audit_core::shutdown;
use isonomic_audit_pipeline::{Budgets, ProcessParams, Reinvestigate};

use super::common::{self, AgentFlags, interrupted, log_progress, parse_csv};
use crate::style::{BOLD, DIM, GREEN, RED, RESET, YELLOW};
use crate::workspace::Workspace;

/// The flags.
#[derive(Debug, Default, clap::Args)]
pub struct Options {
    /// Project identifier (default: the only project in audit.toml)
    #[arg(long)]
    pub project_id: Option<String>,
    /// Resume a specific run
    #[arg(long)]
    pub run_id: Option<String>,
    /// Model to use (default: defaultModel, else ai.model in audit.toml)
    #[arg(long)]
    pub model: Option<String>,
    /// Max conversation turns per batch (default: 40)
    #[arg(long)]
    pub max_turns: Option<u32>,
    /// Reasoning effort: minimal, low, medium, high, or xhigh
    #[arg(long)]
    pub thinking_level: Option<String>,
    /// Re-investigate files. No value = all files. Pass N as a wave marker: productive analyses are tagged with N, and re-running with the same N skips files already done. Bump N for another pass.
    #[arg(long, num_args = 0..=1, value_name = "N")]
    pub reinvestigate: Option<Option<String>>,
    /// Max number of files to process
    #[arg(long)]
    pub limit: Option<usize>,
    /// Batches to process in parallel (default: cores - 1)
    #[arg(long)]
    pub concurrency: Option<usize>,
    /// Only process files matching this path prefix
    #[arg(long, value_name = "PREFIX")]
    pub filter: Option<String>,
    /// Files per batch (default: 1)
    #[arg(long)]
    pub batch_size: Option<usize>,
    /// Override rootPath from project.json
    #[arg(long)]
    pub root: Option<String>,
    /// JSON file with an array of file paths to process (instead of all pending)
    #[arg(long, value_name = "PATH")]
    pub manifest: Option<String>,
    /// Only process files that have a candidate with one of these slugs
    #[arg(long, value_name = "CSV")]
    pub only_slugs: Option<String>,
    /// Skip files whose candidate slugs are all in this set
    #[arg(long, value_name = "CSV")]
    pub skip_slugs: Option<String>,
    /// Stop once the run has used this many input plus output tokens
    #[arg(long, value_name = "N")]
    pub max_tokens: Option<u64>,
    /// Stop once the run's reported cost reaches this many US dollars
    #[arg(long, value_name = "USD")]
    pub max_cost_usd: Option<f64>,
    /// Stop after this long, such as 900, 15m or 2h
    #[arg(long, value_name = "DURATION")]
    pub max_duration: Option<String>,
    /// Share one budget with the other commands of a job: the first command creates PATH from its own limits, later ones run under what is left
    #[arg(long, value_name = "PATH")]
    pub budget_file: Option<String>,
    /// Lens passes on top of the default pass: none, changed or all (default: [process] lenses in audit.toml, else changed with --diff*, all in a full run, none with --files*)
    #[arg(long, value_name = "SCOPE")]
    pub lenses: Option<String>,
    /// Recorded exchanges to answer from (ai.mode = "replay")
    #[arg(long, value_name = "PATH", hide = true)]
    pub replay: Option<String>,
    /// Direct mode: process files changed relative to a ref or range (e.g. origin/main, HEAD~3..HEAD)
    #[arg(long, value_name = "REF", help_heading = "Direct mode")]
    pub diff: Option<String>,
    /// Direct mode: process staged changes
    #[arg(long, help_heading = "Direct mode")]
    pub diff_staged: bool,
    /// Direct mode: process unstaged and untracked changes
    #[arg(long, help_heading = "Direct mode")]
    pub diff_working: bool,
    /// Direct mode: process these files
    #[arg(long, value_name = "CSV", help_heading = "Direct mode")]
    pub files: Option<String>,
    /// Direct mode: process the files listed in PATH, one per line (- for stdin)
    #[arg(long, value_name = "PATH", help_heading = "Direct mode")]
    pub files_from: Option<String>,
    /// Direct mode: do not drop build output, tests and fixtures from the list
    #[arg(long, help_heading = "Direct mode")]
    pub no_ignore: bool,
    /// Direct mode: write a PR comment for this run's findings to PATH
    #[arg(long, value_name = "PATH", help_heading = "Direct mode")]
    pub comment_out: Option<String>,
    /// Direct mode: exit 1 only for findings at or above this severity
    #[arg(long, value_name = "SEVERITY", help_heading = "Direct mode")]
    pub fail_on: Option<String>,
    /// Public repository: the comment and the log carry counts by severity only
    #[arg(long, help_heading = "Direct mode")]
    pub public: bool,
}

impl Options {
    pub fn sources(&self) -> isonomic_audit_pipeline::FileSources {
        isonomic_audit_pipeline::FileSources {
            diff: self.diff.clone(),
            diff_staged: self.diff_staged,
            diff_working: self.diff_working,
            files: parse_csv(self.files.as_deref()),
            files_from: self.files_from.clone(),
            no_ignore: self.no_ignore,
        }
    }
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

pub(crate) fn reinvestigate(v: &Option<Option<String>>) -> Result<Reinvestigate> {
    Ok(match v {
        None => Reinvestigate::No,
        Some(None) => Reinvestigate::All,
        Some(Some(n)) => match n.parse::<u64>() {
            Ok(n) if n >= 1 => Reinvestigate::Marker(n),
            _ => bail!("--reinvestigate value must be a positive integer, got \"{n}\""),
        },
    })
}

/// Runs the command. Returns the process exit code.
pub fn run(o: Options) -> Result<i32> {
    if o.sources().is_direct() {
        return super::direct::run(o);
    }
    if o.fail_on.is_some() || o.public {
        bail!(
            "--fail-on and --public apply to direct mode only \
             (--diff, --diff-staged, --diff-working, --files, --files-from)"
        );
    }
    let ws = Workspace::load()?;
    let project_id = ws.project_id(o.project_id.as_deref())?;
    let reinvestigate = reinvestigate(&o.reinvestigate)?;
    let only_slugs = parse_csv(o.only_slugs.as_deref());
    let skip_slugs = parse_csv(o.skip_slugs.as_deref());
    let max_duration = o.max_duration.as_deref().map(parse_duration).transpose()?;
    let lenses = common::lens_scope(&ws, o.lenses.as_deref(), &o.sources())?;
    let project = ws.store.read_project_config(&project_id).with_context(|| {
        format!("project \"{project_id}\" has no data yet; run `isonomic-audit scan` first")
    })?;
    let root = o.root.clone().unwrap_or_else(|| project.root_path.clone());

    let agent = common::agent(
        &ws,
        &project_id,
        std::path::Path::new(&root),
        &AgentFlags {
            model: o.model.as_deref(),
            max_turns: o.max_turns,
            thinking_level: o.thinking_level.as_deref(),
            replay: o.replay.as_deref(),
        },
    )?;
    let (model, decl) = (agent.model.clone(), agent.decl.clone());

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
    eprintln!("  Lenses: {}", lenses.as_str());
    let own = Budgets {
        max_cost_usd: o.max_cost_usd,
        max_tokens: o.max_tokens,
        max_duration,
        require_usage: false,
    };
    let budget = super::budget::open(&ws, o.budget_file.as_deref(), own)?;
    eprintln!();

    let mut p = ProcessParams::new(Arc::clone(&ws.store), &project_id, agent.investigator);
    p.run_id = o.run_id.clone();
    p.model = model;
    p.config = agent.config;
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
    p.noise_tier = agent.noise_tier;
    p.budgets = budget.budgets;
    p.spend = budget.spend.clone();
    p.lenses = lenses;
    p.spec_docs = decl.as_ref().and_then(|d| d.spec_docs.clone()).unwrap_or_default();
    p.l2_chains = ws.config.as_ref().and_then(|c| c.config.sol.chains.clone());
    p.threat_profiles = ws.config.as_ref().and_then(|c| c.config.sol.profiles.clone());
    // Detecting the threat profiles parses Solidity in a process of its own.
    p.sol_worker = std::env::current_exe().ok();
    p.enrich = Some(isonomic_audit_pipeline::enrich_fn(Arc::clone(&ws.store)));
    p.on_progress = Some(Arc::new(log_progress));

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let result = rt.block_on(async {
        tokio::select! {
            r = isonomic_audit_pipeline::process(p) => Ok(r),
            sig = interrupted() => Err(sig),
        }
    });
    // Whatever ended the run, what it spent goes to the budget file.
    budget.record();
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
    if out.lens_pass_count > 0 {
        eprintln!("  Lens passes: {}", out.lens_pass_count);
    }
    if out.context_pass_count + out.context_cache_hits > 0 {
        eprintln!(
            "  Context passes: {} ({} cached)",
            out.context_pass_count, out.context_cache_hits
        );
    }
    eprintln!("  Findings: {}", out.finding_count);
    if out.error_batch_count > 0 {
        eprintln!("  {}Errored batches: {}{r}", RED(), out.error_batch_count);
    }
    if let Some(why) = out.stopped.as_ref().filter(|w| w.is_budget()) {
        eprintln!("  {y}{}{r}", super::budget::stop_line(why));
    }
    eprintln!();
    if let Some(q) = out.stopped.as_ref().and_then(|w| w.quota()) {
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
