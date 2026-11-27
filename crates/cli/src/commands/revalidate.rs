// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `revalidate`: port of R1's `commands/revalidate.ts`. Exits 1 on a
//! quota stop or when a requested finding got no verdict.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use isonomic_audit_core::shutdown;
use isonomic_audit_core::types::Severity;
use isonomic_audit_pipeline::{RevalidateOptions, revalidate};

use super::common::{self, AgentFlags, interrupted, log_progress, parse_csv};
use crate::style::{BOLD, CYAN, DIM, GREEN, RED, RESET, YELLOW};
use crate::workspace::Workspace;

/// The flags.
#[derive(Debug, Default, clap::Args)]
pub struct Options {
    /// Project identifier (default: the only project in audit.toml)
    #[arg(long)]
    pub project_id: Option<String>,
    /// Record verdicts under a specific revalidation run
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
    /// Only revalidate findings at or above this severity: CRITICAL, HIGH, MEDIUM, HIGH_BUG, BUG or LOW
    #[arg(long, value_name = "SEVERITY")]
    pub min_severity: Option<String>,
    /// Re-check findings that already have a verdict
    #[arg(long)]
    pub force: bool,
    /// Max files to revalidate
    #[arg(long)]
    pub limit: Option<usize>,
    /// Batches to run in parallel (default: cores - 1)
    #[arg(long)]
    pub concurrency: Option<usize>,
    /// Files per revalidation batch (default: 1)
    #[arg(long)]
    pub batch_size: Option<usize>,
    /// Only revalidate files matching this path prefix
    #[arg(long, value_name = "PREFIX")]
    pub filter: Option<String>,
    /// Override rootPath from project.json
    #[arg(long)]
    pub root: Option<String>,
    /// JSON file with an array of file paths to revalidate
    #[arg(long, value_name = "PATH")]
    pub manifest: Option<String>,
    /// Only revalidate findings with one of these slugs
    #[arg(long, value_name = "CSV")]
    pub only_slugs: Option<String>,
    /// Skip findings with any of these slugs
    #[arg(long, value_name = "CSV")]
    pub skip_slugs: Option<String>,
    /// Recorded exchanges to answer from (ai.mode = "replay")
    #[arg(long, value_name = "PATH", hide = true)]
    pub replay: Option<String>,
}

pub(crate) fn severity(s: &str) -> Result<Severity> {
    serde_json::from_value(serde_json::Value::String(s.to_owned())).ok().with_context(|| {
        format!(
            "--min-severity must be one of CRITICAL, HIGH, MEDIUM, HIGH_BUG, BUG, LOW, got \"{s}\""
        )
    })
}

/// Runs the command. Returns the process exit code.
pub fn run(o: Options) -> Result<i32> {
    let ws = Workspace::load()?;
    let project_id = ws.project_id(o.project_id.as_deref())?;
    let min_severity = o.min_severity.as_deref().map(severity).transpose()?;
    let only_slugs = parse_csv(o.only_slugs.as_deref());
    let skip_slugs = parse_csv(o.skip_slugs.as_deref());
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

    let (b, r, d, y) = (BOLD(), RESET(), DIM(), YELLOW());
    eprintln!("{b}Revalidating{r} findings for project {b}{project_id}{r}");
    eprintln!("  Agent: isonomic ({})", agent.model);
    if let Some(s) = min_severity {
        eprintln!("  Min severity: {}", s.as_str());
    }
    if o.force {
        eprintln!("  {y}Force re-checking all findings{r}");
    }
    if let Some(f) = &o.filter {
        eprintln!("  Filter: {f}");
    }
    if !only_slugs.is_empty() {
        eprintln!("  Only slugs: {}", only_slugs.join(", "));
    }
    if !skip_slugs.is_empty() {
        eprintln!("  Skip slugs: {}", skip_slugs.join(", "));
    }
    eprintln!();

    let mut p = RevalidateOptions::new(Arc::clone(&ws.store), &project_id, agent.investigator);
    p.run_id = o.run_id.clone();
    p.model = agent.model;
    p.config = agent.config;
    p.min_severity = min_severity;
    p.force = o.force;
    p.limit = o.limit;
    p.concurrency = o.concurrency;
    p.batch_size = o.batch_size;
    p.filter = o.filter.clone();
    p.root_override = o.root.as_ref().map(PathBuf::from);
    p.manifest_path = o.manifest.as_ref().map(PathBuf::from);
    p.only_slugs = only_slugs;
    p.skip_slugs = skip_slugs;
    p.project_info = agent.decl.as_ref().and_then(|d| d.info_markdown.clone());
    p.noise_tier = agent.noise_tier;
    p.enrich = Some(isonomic_audit_pipeline::enrich_fn(Arc::clone(&ws.store)));
    p.on_progress = Some(Arc::new(log_progress));

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let result = rt.block_on(async {
        tokio::select! {
            r = revalidate(p) => Ok(r),
            sig = interrupted() => Err(sig),
        }
    });
    let out = match result {
        Ok(r) => r?,
        Err(sigterm) => {
            shutdown::flush();
            eprintln!(
                "{}Interrupted.{r} Verdicts written so far are kept; re-run to finish.",
                RED()
            );
            return Ok(shutdown::signal_exit_code(sigterm));
        }
    };

    eprintln!();
    eprintln!("{}Revalidation complete.{r} Run: {b}{}{r}", GREEN(), out.run_id);
    let dupes = if out.duplicates > 0 || out.duplicates_rejected > 0 {
        let rejected = if out.duplicates_rejected > 0 {
            format!(" ({} rejected)", out.duplicates_rejected)
        } else {
            String::new()
        };
        format!("  {d}Dupe: {}{rejected}{r}", out.duplicates)
    } else {
        String::new()
    };
    eprintln!(
        "  {}TP: {}{r}  {}FP: {}{r}  {}Fixed: {}{r}  {y}Uncertain: {}{r}{dupes}",
        GREEN(),
        out.true_positives,
        RED(),
        out.false_positives,
        CYAN(),
        out.fixed,
        out.uncertain
    );
    eprintln!("  {d}Persisted {}/{} requested verdicts{r}", out.revalidated, out.requested);
    if let Some(q) = &out.quota_exhausted {
        eprintln!("{}Isonomic AI quota exhausted:{r} {q}", RED());
        eprintln!("{d}Verdicts written so far are kept; re-run once the quota resets.{r}");
        return Ok(1);
    }
    if !out.unresolved.is_empty() {
        eprintln!();
        eprintln!(
            "{}{} finding(s) did not receive a verdict after repair and split retries:{r}",
            RED(),
            out.unresolved.len()
        );
        for u in out.unresolved.iter().take(20) {
            eprintln!("  {}-{r} {} {d}{}{r} \"{}\"", RED(), u.file_path, u.finding_id, u.title);
        }
        if out.unresolved.len() > 20 {
            eprintln!("  {d}… and {} more{r}", out.unresolved.len() - 20);
        }
        eprintln!(
            "  {d}Raw responses + reconciliation diagnostics: data/{project_id}/revalidation/{}/{r}",
            out.run_id
        );
        return Ok(1);
    }
    if out.revalidated == 0 && !o.force {
        eprintln!(
            "  {d}Tip: pass {r}{b}--force{r}{d} to revalidate findings again (e.g. after fixes).{r}"
        );
    }
    Ok(0)
}
