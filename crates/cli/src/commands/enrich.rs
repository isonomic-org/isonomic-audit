// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `enrich`: port of R1's `commands/enrich.ts`, with the built-in
//! CODEOWNERS provider in the Ownership slot. R1's commit and push of the
//! data directory afterwards is not ported.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use isonomic_audit_core::clock::SystemClock;
use isonomic_audit_pipeline::{CodeOwners, EnrichOptions, EnrichProgressKind, enrich};

use super::revalidate::severity;
use crate::style::{BOLD, DIM, GREEN, RESET};
use crate::workspace::Workspace;

/// The flags.
#[derive(Debug, Default, clap::Args)]
pub struct Options {
    /// Project identifier (default: the only project in audit.toml)
    #[arg(long)]
    pub project_id: Option<String>,
    /// Only enrich files matching this path prefix
    #[arg(long, value_name = "PREFIX")]
    pub filter: Option<String>,
    /// Only enrich files with a finding at this severity or above (CRITICAL, HIGH, HIGH_BUG, MEDIUM, BUG, LOW)
    #[arg(long, value_name = "SEVERITY")]
    pub min_severity: Option<String>,
    /// Re-enrich already-enriched files
    #[arg(long)]
    pub force: bool,
    /// Parallel ownership lookups (default: cores - 1)
    #[arg(long)]
    pub concurrency: Option<usize>,
}

pub fn run(o: Options) -> Result<()> {
    let ws = Workspace::load()?;
    let project_id = ws.project_id(o.project_id.as_deref())?;
    let min_severity = o.min_severity.as_deref().map(severity).transpose()?;
    let project = ws.store.read_project_config(&project_id).with_context(|| {
        format!("project \"{project_id}\" has no data yet; run `isonomic-audit scan` first")
    })?;
    let (b, r, d) = (BOLD(), RESET(), DIM());
    eprintln!("{b}Enriching{r} files with git history for project {b}{project_id}{r}");
    if let Some(f) = &o.filter {
        eprintln!("  Filter: {f}");
    }
    if let Some(s) = min_severity {
        eprintln!("  Min severity: {}", s.as_str());
    }
    if let Some(c) = o.concurrency {
        eprintln!("  Concurrency: {c}");
    }
    let owners = CodeOwners::load(Path::new(&project.root_path), Arc::new(SystemClock));
    if let Some(src) = owners.source() {
        eprintln!("  Ownership: {src}");
    }
    eprintln!();

    let mut p = EnrichOptions::new(Arc::clone(&ws.store), &project_id);
    p.filter = o.filter;
    p.force = o.force;
    p.concurrency = o.concurrency;
    p.min_severity = min_severity;
    if owners.source().is_some() {
        p.ownership = Some(Arc::new(owners));
    }
    p.on_progress = Some(Arc::new(move |p| match p.kind {
        EnrichProgressKind::File => {
            eprintln!("  {d}[{}/{}]{r} {}", p.current.unwrap_or(0), p.total.unwrap_or(0), p.message)
        }
        EnrichProgressKind::Complete => eprintln!("\n{}{}{r}", GREEN(), p.message),
    }));
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let out = rt.block_on(enrich(p))?;
    if out.enriched == 0 {
        eprintln!("No files to enrich (no findings, or already enriched — use --force).");
    }
    Ok(())
}
