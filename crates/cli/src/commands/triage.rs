// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `triage`: port of R1's `commands/triage.ts`.

use std::sync::Arc;

use anyhow::{Context, Result};
use isonomic_audit_core::types::Severity;
use isonomic_audit_pipeline::{ProcessProgress, ProgressType, TriageOptions, triage};

use super::common;
use crate::style::{BOLD, CYAN, DIM, GREEN, RED, RESET, YELLOW};
use crate::workspace::Workspace;

/// The flags.
#[derive(Debug, Default, clap::Args)]
pub struct Options {
    /// Project identifier (default: the only project in audit.toml)
    #[arg(long)]
    pub project_id: Option<String>,
    /// Triage findings of this severity (default: MEDIUM)
    #[arg(long, value_name = "SEVERITY")]
    pub severity: Option<String>,
    /// Re-triage findings that already have a priority
    #[arg(long)]
    pub force: bool,
    /// Max findings to triage
    #[arg(long)]
    pub limit: Option<usize>,
    /// Batches to run in parallel (default: cores - 1)
    #[arg(long)]
    pub concurrency: Option<usize>,
    /// Model to use (default: defaultModel, else ai.model in audit.toml)
    #[arg(long)]
    pub model: Option<String>,
    /// Recorded exchanges to answer from (ai.mode = "replay")
    #[arg(long, value_name = "PATH", hide = true)]
    pub replay: Option<String>,
}

fn log(p: ProcessProgress) {
    let (b, d, r) = (BOLD(), DIM(), RESET());
    match p.kind {
        ProgressType::BatchStarted => eprintln!("{b}{}{r}", p.message),
        ProgressType::AllComplete => eprintln!("\n{d}{}{r}", p.message),
        _ => eprintln!("  {d}{}{r}", p.message),
    }
}

pub fn run(o: Options) -> Result<i32> {
    let ws = Workspace::load()?;
    let project_id = ws.project_id(o.project_id.as_deref())?;
    ws.store.read_project_config(&project_id).with_context(|| {
        format!("project \"{project_id}\" has no data yet; run `isonomic-audit scan` first")
    })?;
    let sev = o.severity.as_deref().unwrap_or("MEDIUM");
    let severity: Severity = serde_json::from_value(serde_json::Value::String(sev.to_owned()))
        .ok()
        .with_context(|| {
            format!("--severity must be one of CRITICAL, HIGH, MEDIUM, HIGH_BUG, BUG, LOW, got \"{sev}\"")
        })?;
    let (model, client) = common::client(&ws, o.model.as_deref(), o.replay.as_deref())?;
    let decl = ws.config.as_ref().and_then(|c| c.find_project(&project_id).cloned());

    let (b, r) = (BOLD(), RESET());
    eprintln!("{b}Triaging{r} {} findings for project {b}{project_id}{r}", severity.as_str());
    eprintln!("  Model: {model} (lightweight — no code reading)");
    if o.force {
        eprintln!("  {}Force re-triaging already-triaged findings{r}", YELLOW());
    }
    eprintln!();

    let mut p = TriageOptions::new(Arc::clone(&ws.store), &project_id, client);
    p.model = model;
    p.severity = severity;
    p.force = o.force;
    p.limit = o.limit;
    p.concurrency = o.concurrency;
    p.project_info = decl.and_then(|d| d.info_markdown);
    p.on_progress = Some(Arc::new(log));
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let out = rt.block_on(triage(p))?;

    eprintln!();
    eprintln!("{}Triage complete.{r}", GREEN());
    eprintln!(
        "  {}P0: {}{r}  {}P1: {}{r}  {}P2: {}{r}  {}skip: {}{r}",
        RED(),
        out.p0,
        YELLOW(),
        out.p1,
        CYAN(),
        out.p2,
        DIM(),
        out.skip
    );
    Ok(0)
}
