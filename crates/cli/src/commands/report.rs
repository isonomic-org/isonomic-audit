// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `report`: port of R1's `commands/report.ts`. Writes `report.json` and
//! `report.md` under the project's `reports/` and prints a summary. With
//! `--maturity` (Isonomic addition) it writes the readiness report instead
//! (`maturity.rs`).

use anyhow::{Context, Result};
use isonomic_audit_report::report::{
    ACTIONABLE, STDOUT_PER_SEVERITY_LIMIT, by_severity, report_json, report_markdown, select,
    shown, total_actionable,
};

use crate::style::{BOLD, DIM, RESET, severity_color};
use crate::workspace::Workspace;

/// The flags.
#[derive(Debug, Default, clap::Args)]
pub struct Options {
    /// Project identifier (default: the only project in audit.toml)
    #[arg(long)]
    pub project_id: Option<String>,
    /// Only files a specific run analysed
    #[arg(long, conflicts_with = "maturity")]
    pub run_id: Option<String>,
    /// Write the code-maturity readiness report for a Solidity project instead (one model pass; run by hand)
    #[arg(long)]
    pub maturity: bool,
    #[command(flatten)]
    pub m: super::maturity::Flags,
}

/// Runs the command. Returns the process exit code.
pub fn run(o: Options) -> Result<i32> {
    if o.maturity {
        return super::maturity::run(o.project_id.as_deref(), &o.m);
    }
    findings(o.project_id.as_deref(), o.run_id.as_deref()).map(|()| 0)
}

fn findings(project_id: Option<&str>, run_id: Option<&str>) -> Result<()> {
    let ws = Workspace::load()?;
    let project_id = ws.project_id(project_id)?;
    ws.store.read_project_config(&project_id).with_context(|| {
        format!("project \"{project_id}\" has no data yet; run `isonomic-audit scan` first")
    })?;
    let all = ws.store.load_all_file_records(&project_id)?;
    let records = select(&all, run_id);
    if records.is_empty() {
        eprintln!("No analyzed files found. Run `isonomic-audit process` first.");
        return Ok(());
    }
    let now = ws.store.now_iso();
    let json_path = ws.store.root().report_json_path(&project_id, run_id)?;
    let md_path = ws.store.root().report_md_path(&project_id, run_id)?;
    if let Some(dir) = json_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let json = report_json(&records, &project_id, run_id, &now);
    std::fs::write(&json_path, serde_json::to_string_pretty(&json)? + "\n")?;
    std::fs::write(&md_path, report_markdown(&records, &project_id, &now))?;

    let (b, r, d) = (BOLD(), RESET(), DIM());
    let date: String = now.chars().take(10).collect();
    eprintln!();
    eprintln!("{b}Vulnerability scan report — {project_id}{r}");
    let run = run_id.map(|id| format!(" · run {id}")).unwrap_or_default();
    eprintln!("{d}Generated {date}{run}{r}");
    eprintln!();
    eprintln!("  Files analyzed: {}", records.len());
    eprintln!("  Findings:       {}", total_actionable(&records));
    eprintln!();
    for s in ACTIONABLE {
        let n = by_severity(&records, s).len();
        let c = if n > 0 { severity_color(s) } else { d };
        eprintln!("  {c}{:<8}{r}  {n}", s.as_str());
    }
    for s in ACTIONABLE {
        let list = shown(by_severity(&records, s));
        if list.is_empty() {
            continue;
        }
        eprintln!();
        eprintln!("{}{b}{}{r} ({})", severity_color(s), s.as_str(), list.len());
        for l in list.iter().take(STDOUT_PER_SEVERITY_LIMIT) {
            let line = l.finding.line_numbers.first().map(|n| format!(":{n}")).unwrap_or_default();
            eprintln!("  • {}", l.finding.title);
            eprintln!("    {d}{}{line}{r}", l.file_path);
        }
        if list.len() > STDOUT_PER_SEVERITY_LIMIT {
            eprintln!("    {d}… and {} more{r}", list.len() - STDOUT_PER_SEVERITY_LIMIT);
        }
    }
    eprintln!();
    eprintln!("{d}Reports written:{r}");
    eprintln!("  {}", json_path.display());
    eprintln!("  {}", md_path.display());
    Ok(())
}
