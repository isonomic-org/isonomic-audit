// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `process` direct mode: port of R1's `processDirectMode`. Resolve the
//! file list, create the project if needed, scan just those files, then
//! investigate every one of them. Exit 0 when the run produced no
//! findings (with `--fail-on`, none at or above that severity), 1 when it
//! did, a batch failed, a budget stopped the run early, or a token limit is
//! set and the model API reports no usage. `--comment-out` writes the PR comment;
//! `--public` keeps titles, paths and lines out of the comment and the log.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Result, anyhow};
use isonomic_audit_core::shutdown;
use isonomic_audit_core::types::Severity;
use isonomic_audit_pipeline::{Budgets, ProcessParams, StopReason, resolve_files};
use isonomic_audit_report::{PrCommentOptions, render_pr_comment, severity_rank};
use isonomic_audit_scanner::scan::{ScanFilesParams, scan_files};

use super::common::{self, AgentFlags, interrupted, log_progress};
use super::process::{Options, parse_duration};
use super::revalidate::severity;
use crate::style::{BOLD, DIM, GREEN, RED, RESET, YELLOW};
use crate::workspace::{Workspace, direct_project};

pub fn run(o: Options) -> Result<i32> {
    let sources = o.sources();
    let given = sources.given();
    if given.len() > 1 {
        return Err(anyhow!("Conflicting file sources: {}. Pick exactly one.", given.join(", ")));
    }
    let fail_on: Option<Severity> =
        o.fail_on.as_deref().map(severity).transpose().map_err(|_| {
            anyhow!(
                "--fail-on must be one of CRITICAL, HIGH, MEDIUM, HIGH_BUG, BUG, LOW, got \"{}\"",
                o.fail_on.as_deref().unwrap_or_default()
            )
        })?;
    let max_duration = o.max_duration.as_deref().map(parse_duration).transpose()?;
    let (y, r, b, d) = (YELLOW(), RESET(), BOLD(), DIM());
    if o.reinvestigate.is_some() {
        eprintln!(
            "{y}Note: --reinvestigate is ignored in direct mode (file list is authoritative).{r}"
        );
    }
    if o.manifest.is_some() {
        eprintln!(
            "{y}Note: --manifest is ignored in direct mode; --files / --files-from / --diff* take precedence.{r}"
        );
    }

    let ws = Workspace::load()?;
    let lenses = common::lens_scope(&ws, o.lenses.as_deref(), &sources)?;
    let (project_id, root, auto_created) =
        direct_project(&ws, o.project_id.as_deref(), o.root.as_deref())?;
    ws.store.ensure_project(&project_id, &root)?;
    let agent = common::agent(
        &ws,
        &project_id,
        &root,
        &AgentFlags {
            model: o.model.as_deref(),
            max_turns: o.max_turns,
            thinking_level: o.thinking_level.as_deref(),
            replay: o.replay.as_deref(),
        },
    )?;
    let resolved =
        resolve_files(&root, ws.store.root().path(), &sources).map_err(anyhow::Error::msg)?;

    eprintln!("{b}Direct process{r} project {b}{project_id}{r}");
    if auto_created {
        eprintln!("  {d}Auto-created project at {}{r}", root.display());
    }
    if !o.public {
        eprintln!("  Source: {}", resolved.source_label);
    }
    eprintln!("  Files: {}", resolved.file_paths.len());
    eprintln!("  Agent: isonomic ({})", agent.model);
    eprintln!("  Root: {}", root.display());
    eprintln!("  Lenses: {}", lenses.as_str());
    // A token limit that cannot be enforced fails the run (the endpoint
    // reports no usage): a pull request job must not run uncapped.
    let own = Budgets {
        max_cost_usd: o.max_cost_usd,
        max_tokens: o.max_tokens,
        max_duration,
        require_usage: true,
    };
    let budget = super::budget::open(&ws, o.budget_file.as_deref(), own)?;
    eprintln!();
    if resolved.file_paths.is_empty() {
        let label = if o.public { "the file source" } else { resolved.source_label.as_str() };
        eprintln!("{y}No files matched {label} (after ignore filter).{r}");
        eprintln!("{}Nothing to process — exit 0.{r}", GREEN());
        return Ok(0);
    }

    eprintln!("{b}Scanning {} file(s)…{r}", resolved.file_paths.len());
    let registry = crate::commands::scan::registry(&ws, &root)?;
    let analyzers = crate::commands::scan::analyzers(&ws)?;
    let scanned = scan_files(
        &ws.store,
        ScanFilesParams {
            project_id: &project_id,
            root: &root,
            matchers: &registry,
            file_paths: &resolved.file_paths,
            analyzers: &analyzers,
            matcher_slugs: None,
            source: Some(resolved.source_label.clone()),
        },
        &mut |_| {},
    )?;
    eprintln!(
        "  {d}{} candidate(s) across {} file(s){r}",
        scanned.candidate_count, scanned.files_scanned
    );
    eprintln!();

    let decl = agent.decl.clone();
    let mut p = ProcessParams::new(Arc::clone(&ws.store), &project_id, agent.investigator);
    p.run_id = o.run_id.clone();
    p.model = agent.model;
    p.config = agent.config;
    p.concurrency = o.concurrency;
    p.batch_size = o.batch_size;
    p.root_override = Some(root.clone());
    p.file_paths = Some(resolved.file_paths.clone());
    p.source = Some(resolved.source_label.clone());
    p.project_info = decl.as_ref().and_then(|d| d.info_markdown.clone());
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
    p.diff_base = sources.diff_base();
    p.enrich = Some(isonomic_audit_pipeline::enrich_fn(Arc::clone(&ws.store)));
    // The agent's progress names files and tools; a public log gets none of it.
    p.on_progress = if o.public { None } else { Some(Arc::new(log_progress)) };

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
            shutdown::flush();
            eprintln!("{}Interrupted.{r} The run is marked error; re-run to resume.", RED());
            return Ok(shutdown::signal_exit_code(sigterm));
        }
    };
    if !o.public {
        for w in &out.warnings {
            eprintln!("{y}{w}{r}");
        }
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
    if let Some(q) = out.stopped.as_ref().and_then(|w| w.quota()) {
        eprintln!("{}Isonomic AI quota exhausted:{r} {q}", RED());
        return Ok(1);
    }
    if out.stopped == Some(StopReason::UsageUnreported) {
        eprintln!();
        eprintln!(
            "{}The model API reported no token usage, so the token limit cannot be enforced — exiting 1.{r}",
            RED()
        );
        return Ok(1);
    }
    // A budget stop that leaves changed files uninvestigated is never a
    // clean review. A cost or duration limit that trips on the last batch
    // left nothing out; the token limit also cuts batches in flight short,
    // so it always counts.
    if let Some(StopReason::Tokens { limit, used }) = out.stopped {
        eprintln!();
        eprintln!(
            "{}Stopped at the token limit ({used} of {limit} tokens); the investigation was cut short — exiting 1.{r}",
            RED()
        );
        return Ok(1);
    }
    let stopped = match out.stopped {
        Some(StopReason::Cost { limit, spent }) => {
            Some(format!("the cost limit (${spent:.2} of ${limit:.2})"))
        }
        Some(StopReason::Duration { limit }) => {
            Some(format!("the duration limit ({}s)", limit.as_secs()))
        }
        _ => None,
    };
    // A stop between a file's passes fails its batch without leaving the
    // file out of the default pass; it is still a budget stop.
    let cut_short = out.analysis_count < resolved.file_paths.len() || out.error_batch_count > 0;
    if let Some(why) = stopped.filter(|_| cut_short) {
        eprintln!();
        eprintln!("{}Stopped at {why} before every file was investigated — exiting 1.{r}", RED());
        return Ok(1);
    }
    if out.error_batch_count > 0 {
        eprintln!();
        eprintln!(
            "{}{} batch(es) errored — exiting 1 (agent failure, not a clean review).{r}",
            RED(),
            out.error_batch_count
        );
        return Ok(1);
    }

    let records = ws.store.load_all_file_records(&project_id)?;
    if let Some(path) = &o.comment_out
        && out.finding_count > 0
    {
        let opts = PrCommentOptions {
            run_id: &out.run_id,
            source: Some(&resolved.source_label),
            public: o.public,
        };
        if let Some(md) = render_pr_comment(&records, &opts) {
            let abs = std::path::absolute(PathBuf::from(path))?;
            write_comment(&abs, &md)?;
            eprintln!("  {d}Wrote PR comment to {}{r}", abs.display());
        }
    }

    // Findings this run produced that count toward the exit code.
    let counted = records
        .iter()
        .flat_map(|r| &r.findings)
        .filter(|f| f.produced_by_run_id.as_deref() == Some(out.run_id.as_str()))
        .filter(|f| fail_on.is_none_or(|min| severity_rank(f.severity) <= severity_rank(min)))
        .count();
    let counted = if fail_on.is_some() { counted } else { out.finding_count };
    if counted > 0 {
        eprintln!();
        let at = fail_on.map(|s| format!(" at or above {}", s.as_str())).unwrap_or_default();
        eprintln!("{}{counted} new finding(s){at} — exiting 1{r}", RED());
        return Ok(1);
    }
    eprintln!();
    match fail_on {
        Some(s) if out.finding_count > 0 => {
            eprintln!("{}No findings at or above {}.{r}", GREEN(), s.as_str())
        }
        _ => eprintln!("{}No findings.{r}", GREEN()),
    }
    Ok(0)
}

fn write_comment(path: &Path, md: &str) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, md)?;
    Ok(())
}
