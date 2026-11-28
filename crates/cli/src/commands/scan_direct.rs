// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `scan` direct mode (Isonomic addition, spec 8): scan only the files a
//! diff or a list names, with no model, and write the candidate counts per
//! matcher as markdown for the CI job summary. The summary carries matcher
//! slugs and counts only: no paths, no lines.
//!
//! One exception (spec 8): a high-severity Solidity lint on a changed
//! contract fails the scan, and is printed with its lint ID, file and line.
//! That is safe on a public repository: it says nothing a public linter
//! would not. The analyzers' notes name the files they could not fully
//! read; they say nothing about what was found.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Result, anyhow};
use isonomic_audit_core::registry::ProjectAnalyzer;
use isonomic_audit_core::types::{CandidateMatch, FileRecord};
use isonomic_audit_pipeline::{FileSources, resolve_files};
use isonomic_audit_scanner::scan::{ScanFilesParams, scan_files};

use super::common::parse_csv;
use crate::style::{BOLD, DIM, GREEN, RESET, YELLOW, pad};
use crate::workspace::{Workspace, direct_project};

/// The direct-mode flags of `scan`.
#[derive(Debug, Default, clap::Args)]
pub struct DirectFlags {
    /// Direct mode: scan files changed relative to a ref or range (e.g. origin/main, HEAD~3..HEAD)
    #[arg(long, value_name = "REF", help_heading = "Direct mode")]
    pub diff: Option<String>,
    /// Direct mode: scan staged changes
    #[arg(long, help_heading = "Direct mode")]
    pub diff_staged: bool,
    /// Direct mode: scan unstaged and untracked changes
    #[arg(long, help_heading = "Direct mode")]
    pub diff_working: bool,
    /// Direct mode: scan these files
    #[arg(long, value_name = "CSV", help_heading = "Direct mode")]
    pub files: Option<String>,
    /// Direct mode: scan the files listed in PATH, one per line (- for stdin)
    #[arg(long, value_name = "PATH", help_heading = "Direct mode")]
    pub files_from: Option<String>,
    /// Direct mode: do not drop build output, tests and fixtures from the list
    #[arg(long, help_heading = "Direct mode")]
    pub no_ignore: bool,
    /// Direct mode: write the candidate counts per matcher to PATH as markdown
    #[arg(long, value_name = "PATH", help_heading = "Direct mode")]
    pub summary_out: Option<String>,
}

impl DirectFlags {
    pub fn sources(&self) -> FileSources {
        FileSources {
            diff: self.diff.clone(),
            diff_staged: self.diff_staged,
            diff_working: self.diff_working,
            files: parse_csv(self.files.as_deref()),
            files_from: self.files_from.clone(),
            no_ignore: self.no_ignore,
        }
    }
}

/// Candidates per matcher slug over `paths`, most hits first, then by slug.
pub fn counts(records: &[FileRecord], paths: &[String]) -> Vec<(String, usize)> {
    let mut by: BTreeMap<&str, usize> = BTreeMap::new();
    for r in records.iter().filter(|r| paths.contains(&r.file_path)) {
        for c in &r.candidates {
            *by.entry(c.vuln_slug.as_str()).or_default() += 1;
        }
    }
    let mut v: Vec<(String, usize)> = by.into_iter().map(|(s, n)| (s.to_owned(), n)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v
}

/// One line per analyzer candidate that fails the scan: `path:line id`.
pub fn failing(
    hits: &[(String, CandidateMatch)],
    analyzers: &[std::sync::Arc<dyn ProjectAnalyzer>],
) -> Vec<String> {
    let mut lines: Vec<String> = hits
        .iter()
        .filter(|(_, c)| analyzers.iter().any(|a| a.fails_scan(&c.vuln_slug)))
        .map(|(path, c)| {
            let line = c.line_numbers.first().map(|n| n.to_string()).unwrap_or_default();
            let id = c.vuln_slug.split_once('-').map_or(c.vuln_slug.as_str(), |(_, id)| id);
            format!("{path}:{line} {id}")
        })
        .collect();
    lines.sort();
    lines.dedup();
    lines
}

/// The job summary.
pub fn summary(
    files: usize,
    counts: &[(String, usize)],
    failing: &[String],
    notes: &[String],
) -> String {
    let total: usize = counts.iter().map(|c| c.1).sum();
    let mut md = String::from("### Isonomic Audit scan\n\n");
    md += &format!("{files} changed file(s) scanned, {total} candidate(s).\n");
    if !counts.is_empty() {
        md += "\n| Matcher | Candidates |\n|---|---|\n";
        for (slug, n) in counts {
            md += &format!("| `{slug}` | {n} |\n");
        }
    }
    for note in notes {
        md += &format!("\n- {note}\n");
    }
    if !failing.is_empty() {
        md += &format!(
            "\n**{} high-severity Solidity lint(s) on changed contracts fail this check:**\n\n",
            failing.len()
        );
        for line in failing {
            md += &format!("- `{line}`\n");
        }
    }
    md
}

pub fn run(
    project_id: Option<&str>,
    root: Option<&str>,
    matchers: Option<&str>,
    f: &DirectFlags,
) -> Result<()> {
    let sources = f.sources();
    let given = sources.given();
    if given.len() > 1 {
        return Err(anyhow!("Conflicting file sources: {}. Pick exactly one.", given.join(", ")));
    }
    let slugs: Option<Vec<String>> =
        matchers.map(|m| m.split(',').map(|s| s.trim().to_owned()).collect());
    let ws = Workspace::load()?;
    let (project_id, root, _) = direct_project(&ws, project_id, root)?;
    ws.store.ensure_project(&project_id, &root)?;
    let resolved =
        resolve_files(&root, ws.store.root().path(), &sources).map_err(anyhow::Error::msg)?;
    let (b, r, d) = (BOLD(), RESET(), DIM());
    eprintln!("{b}Direct scan{r} project {b}{project_id}{r}");
    eprintln!("  Source: {}", resolved.source_label);
    eprintln!("  Files: {}", resolved.file_paths.len());
    let mut failed: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let counts = if resolved.file_paths.is_empty() {
        eprintln!(
            "{}No files matched {} (after ignore filter).{r}",
            YELLOW(),
            resolved.source_label
        );
        Vec::new()
    } else {
        let registry = super::scan::registry(&ws, &root)?;
        let analyzers = super::scan::analyzers(&ws)?;
        let out = scan_files(
            &ws.store,
            ScanFilesParams {
                project_id: &project_id,
                root: &root,
                matchers: &registry,
                file_paths: &resolved.file_paths,
                analyzers: &analyzers,
                matcher_slugs: slugs.as_deref(),
                source: Some(resolved.source_label.clone()),
            },
            &mut |_| {},
        )?;
        eprintln!(
            "  {d}{} candidate(s) across {} file(s){r}",
            out.candidate_count, out.files_scanned
        );
        super::scan::print_notes(&out.analyzer_notes);
        failed = failing(&out.analyzer_hits, &analyzers);
        notes = out.analyzer_notes;
        counts(&ws.store.load_all_file_records(&project_id)?, &resolved.file_paths)
    };
    if !counts.is_empty() {
        eprintln!();
        eprintln!("{b}Matchers that fired{r}");
        for (slug, n) in &counts {
            let es = if *n == 1 { "" } else { "es" };
            eprintln!("  {} {d}{n} match{es}{r}", pad(slug, 36));
        }
    }
    if let Some(path) = &f.summary_out {
        let abs = std::path::absolute(PathBuf::from(path))?;
        if let Some(dir) = abs.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&abs, summary(resolved.file_paths.len(), &counts, &failed, &notes))?;
        eprintln!("  {d}Wrote the summary to {}{r}", abs.display());
    }
    eprintln!();
    if !failed.is_empty() {
        eprintln!("{b}High-severity Solidity lints on changed contracts{r}");
        for line in &failed {
            eprintln!("  {line}");
        }
        eprintln!();
        return Err(anyhow!(
            "{} high-severity Solidity lint(s) on changed contracts; fix them or suppress \
             each with a reviewed inline comment",
            failed.len()
        ));
    }
    eprintln!("{}Scan complete.{r}", GREEN());
    Ok(())
}
