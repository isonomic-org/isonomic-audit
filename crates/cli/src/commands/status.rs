// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `status`: port of R1's `commands/status.ts`.

use anyhow::Result;
use isonomic_audit_core::types::{FileStatus, Priority, Severity, Verdict};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::style::{
    BOLD, CYAN, DIM, GREEN, MAGENTA, RED, RESET, YELLOW, format_duration, to_fixed,
};
use crate::workspace::Workspace;

fn millis(iso: &str) -> Option<i64> {
    let t = OffsetDateTime::parse(iso, &Rfc3339).ok()?;
    i64::try_from(t.unix_timestamp_nanos() / 1_000_000).ok()
}

pub fn run(project_id: Option<&str>) -> Result<()> {
    let ws = Workspace::load()?;
    let project_id = ws.project_id(project_id)?;
    let (b, r, d) = (BOLD(), RESET(), DIM());
    let Ok(project) = ws.store.read_project_config(&project_id) else {
        eprintln!("No project found for {b}{project_id}{r}");
        return Ok(());
    };
    let records = ws.store.load_all_file_records(&project_id)?;
    let runs = ws.store.list_runs(&project_id)?;

    let count = |s: FileStatus| records.iter().filter(|r| r.status == s).count();
    let findings: Vec<_> = records.iter().flat_map(|r| &r.findings).collect();
    let sev = |s: Severity| findings.iter().filter(|f| f.severity == s).count();

    eprintln!("{b}Project: {project_id}{r}");
    eprintln!("  Root: {}", project.root_path);
    eprintln!("  Files tracked: {}", records.len());
    eprintln!();
    eprintln!("  {b}Status{r}");
    eprintln!("    {}analyzed:{r}   {}", GREEN(), count(FileStatus::Analyzed));
    let processing = count(FileStatus::Processing);
    if processing > 0 {
        eprintln!("    {}processing:{r} {processing}", YELLOW());
    }
    eprintln!("    {d}pending:{r}    {}", count(FileStatus::Pending));
    let errors = count(FileStatus::Error);
    if errors > 0 {
        eprintln!("    {}error:{r}      {errors}", RED());
    }
    eprintln!();

    if !findings.is_empty() {
        eprintln!("  {b}Findings{r}");
        eprintln!(
            "    {}CRITICAL: {}{r}  |  {}HIGH: {}{r}  |  {}MEDIUM: {}{r}  |  {m}HIGH_BUG: {}{r}  |  {m}BUG: {}{r}",
            RED(),
            sev(Severity::Critical),
            YELLOW(),
            sev(Severity::High),
            CYAN(),
            sev(Severity::Medium),
            sev(Severity::HighBug),
            sev(Severity::Bug),
            m = MAGENTA(),
        );
        let validated: Vec<_> = findings.iter().filter_map(|f| f.revalidation.as_ref()).collect();
        if !validated.is_empty() {
            let v = |x: Verdict| validated.iter().filter(|r| r.verdict == x).count();
            let dup = v(Verdict::Duplicate);
            let dup_suffix = if dup > 0 { format!("  {d}Dupe: {dup}{r}") } else { String::new() };
            eprintln!(
                "    Revalidated: {}/{}  {}TP: {}{r}  {}FP: {}{r}  {}Fixed: {}{r}  {}Uncertain: {}{r}{dup_suffix}",
                validated.len(),
                findings.len(),
                GREEN(),
                v(Verdict::TruePositive),
                RED(),
                v(Verdict::FalsePositive),
                CYAN(),
                v(Verdict::Fixed),
                YELLOW(),
                v(Verdict::Uncertain),
            );
        }
        let triaged: Vec<_> = findings.iter().filter_map(|f| f.triage.as_ref()).collect();
        if !triaged.is_empty() {
            let p = |x: Priority| triaged.iter().filter(|t| t.priority == x).count();
            eprintln!(
                "    Triaged: {}/{}  {}P0: {}{r}  {}P1: {}{r}  {}P2: {}{r}  {d}skip: {}{r}",
                triaged.len(),
                findings.len(),
                RED(),
                p(Priority::P0),
                YELLOW(),
                p(Priority::P1),
                CYAN(),
                p(Priority::P2),
                p(Priority::Skip),
            );
        }
        eprintln!();
    }

    if !runs.is_empty() {
        eprintln!("  {b}Recent runs{r} ({} total)", runs.len());
        for run in runs.iter().take(5) {
            let elapsed = match (&run.completed_at, millis(&run.created_at)) {
                (Some(done), Some(start)) => {
                    millis(done).map_or("running".to_owned(), |e| format_duration(e - start))
                }
                _ => "running".to_owned(),
            };
            let st = &run.stats;
            let truthy = |n: Option<isonomic_audit_core::Num>| {
                n.map(|v| v.get()).filter(|v| *v != 0.0 && !v.is_nan())
            };
            let mut parts = Vec::new();
            if let Some(v) = truthy(st.files_scanned) {
                parts.push(format!("scanned: {v}"));
            }
            if let Some(v) = truthy(st.files_processed) {
                parts.push(format!("processed: {v}"));
            }
            if let Some(v) = truthy(st.findings_count) {
                parts.push(format!("findings: {v}"));
            }
            if let Some(v) = truthy(st.total_cost_usd) {
                parts.push(format!("${}", to_fixed(v, 2)));
            }
            let (ti, to) = (truthy(st.total_input_tokens), truthy(st.total_output_tokens));
            if ti.is_some() || to.is_some() {
                let total = ti.unwrap_or(0.0) + to.unwrap_or(0.0);
                parts.push(format!("{}k tokens", to_fixed(total / 1000.0, 0)));
            }
            let stats =
                if parts.is_empty() { String::new() } else { format!(" ({})", parts.join(", ")) };
            let kind = serde_json::to_value(run.kind)?;
            let phase = serde_json::to_value(run.phase)?;
            eprintln!(
                "    {d}{}{r} {} {} {elapsed}{stats}",
                run.run_id,
                kind.as_str().unwrap_or_default(),
                phase.as_str().unwrap_or_default()
            );
        }
    }
    Ok(())
}
