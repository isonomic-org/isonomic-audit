// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `export`: port of R1's `commands/export.ts`, plus `--format sarif`
//! (Isonomic addition). JSON and SARIF go to stdout unless `--out`.

use std::path::Path;

use anyhow::{Result, bail};
use isonomic_audit_core::clock::ms_from_iso;
use isonomic_audit_report::export::{
    ExportFilters, collect, list_project_ids, to_json_string, write_md_dir,
};
use isonomic_audit_report::sarif::to_sarif;
use time::{OffsetDateTime, Time, UtcOffset};

use super::common::parse_csv;
use super::revalidate::severity;
use crate::style::{BOLD, DIM, GREEN, RESET, YELLOW};
use crate::workspace::Workspace;

/// The flags.
#[derive(Debug, Default, clap::Args)]
pub struct Options {
    /// Output format: json (default), md-dir or sarif
    #[arg(long, default_value = "json")]
    pub format: String,
    /// Comma-separated project IDs (omit for all)
    #[arg(long, value_name = "CSV")]
    pub project_id: Option<String>,
    /// Only export findings at this severity or above (CRITICAL, HIGH, HIGH_BUG, MEDIUM, BUG, LOW)
    #[arg(long, value_name = "SEVERITY")]
    pub min_severity: Option<String>,
    /// Only export findings at this exact severity
    #[arg(long, value_name = "SEVERITY")]
    pub only_severity: Option<String>,
    /// Only findings whose most recent analysis was today (local time)
    #[arg(long)]
    pub discovered_today: bool,
    /// Only findings whose most recent analysis was on or after this ISO timestamp
    #[arg(long, value_name = "ISO")]
    pub since: Option<String>,
    /// Only findings revalidated as true-positive
    #[arg(long)]
    pub only_true_positive: bool,
    /// Include findings revalidated as fixed, false-positive, accepted-risk or duplicate
    #[arg(long)]
    pub include_resolved: bool,
    /// Deprecated: false positives are hidden by default; no effect
    #[arg(long)]
    pub exclude_false_positive: bool,
    /// Only export findings with these vulnSlugs
    #[arg(long, value_name = "CSV")]
    pub only_slugs: Option<String>,
    /// Drop findings with these vulnSlugs
    #[arg(long, value_name = "CSV")]
    pub skip_slugs: Option<String>,
    /// Drop findings that have no ownership data (no assignee, no teams)
    #[arg(long)]
    pub require_owner: bool,
    /// Only export findings produced by this agent type
    #[arg(long, value_name = "TYPE")]
    pub only_agent: Option<String>,
    /// Only export findings produced under this --reinvestigate wave marker
    #[arg(long, value_name = "N")]
    pub only_marker: Option<String>,
    /// Output path: a file for json and sarif (default: stdout), a directory for md-dir (required)
    #[arg(long, value_name = "PATH")]
    pub out: Option<String>,
}

fn start_of_today_local(now_ms: i64) -> i64 {
    let offset = UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC);
    let now = OffsetDateTime::from_unix_timestamp_nanos(i128::from(now_ms) * 1_000_000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .to_offset(offset);
    let midnight = now.replace_time(Time::MIDNIGHT);
    (midnight.unix_timestamp_nanos() / 1_000_000) as i64
}

fn write_out(text: &str, out: Option<&str>, n: usize) -> Result<()> {
    match out {
        Some(p) => {
            let abs = std::path::absolute(Path::new(p))?;
            if let Some(dir) = abs.parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(&abs, format!("{text}\n"))?;
            eprintln!("\n{}Exported {n} finding(s){} → {}{p}{}", GREEN(), RESET(), BOLD(), RESET());
        }
        None => println!("{text}"),
    }
    Ok(())
}

pub fn run(o: Options) -> Result<()> {
    let ws = Workspace::load()?;
    let ids = match &o.project_id {
        Some(csv) => parse_csv(Some(csv)),
        None => list_project_ids(&ws.store),
    };
    let format = o.format.as_str();
    if !matches!(format, "json" | "md-dir" | "sarif") {
        bail!("--format must be \"json\", \"md-dir\" or \"sarif\", got \"{format}\"");
    }
    if format == "md-dir" && o.out.is_none() {
        bail!("--format md-dir requires --out <dir>");
    }
    let min_severity = o.min_severity.as_deref().map(severity).transpose()?;
    let only_severity = match o.only_severity.as_deref() {
        Some(s) => Some(
            severity(s)
                .map_err(|_| anyhow::anyhow!("--only-severity: not a valid severity: {s}"))?,
        ),
        None => None,
    };
    let (mut since_ms, mut until_ms) = (None, None);
    if o.discovered_today {
        let start = start_of_today_local(ws.store.clock().now_ms());
        since_ms = Some(start);
        until_ms = Some(start + 24 * 60 * 60 * 1000);
    } else if let Some(s) = &o.since {
        let Some(t) = ms_from_iso(s) else { bail!("--since: not a valid ISO timestamp: {s}") };
        since_ms = Some(t);
    }
    let only_marker = match &o.only_marker {
        Some(m) => match m.parse::<f64>() {
            Ok(v) if v.is_finite() => Some(v),
            _ => bail!("--only-marker must be a number, got \"{m}\""),
        },
        None => None,
    };
    let filters = ExportFilters {
        min_severity,
        only_severity,
        since_ms,
        until_ms,
        only_true_positive: o.only_true_positive,
        include_resolved: o.include_resolved,
        only_slugs: parse_csv(o.only_slugs.as_deref()),
        skip_slugs: parse_csv(o.skip_slugs.as_deref()),
        require_owner: o.require_owner,
        only_agent: o.only_agent.clone(),
        only_marker,
    };

    let (b, r, d, y) = (BOLD(), RESET(), DIM(), YELLOW());
    eprintln!("{b}Exporting findings ({format}){r}");
    let shown = if ids.is_empty() { "(none)".to_owned() } else { ids.join(", ") };
    eprintln!("  Projects: {shown}");
    if let Some(s) = min_severity {
        eprintln!("  Min severity: {}", s.as_str());
    }
    if let Some(s) = only_severity {
        eprintln!("  Only severity: {}", s.as_str());
    }
    if o.discovered_today {
        eprintln!("  {y}Filter: discovered today only{r}");
    }
    if let Some(s) = &o.since {
        eprintln!("  Filter: discovered since {s}");
    }
    if o.only_true_positive {
        eprintln!("  Filter: only revalidated true-positive");
    }
    let verb = if o.include_resolved { "including" } else { "hiding" };
    eprintln!("  Filter: {verb} resolved verdicts (fixed/false-positive/accepted-risk)");
    if o.exclude_false_positive {
        eprintln!("  {y}Note: --exclude-false-positive is now the default; flag is a no-op.{r}");
    }
    if !filters.only_slugs.is_empty() {
        eprintln!("  Only slugs: {}", filters.only_slugs.join(", "));
    }
    if !filters.skip_slugs.is_empty() {
        eprintln!("  Skip slugs: {}", filters.skip_slugs.join(", "));
    }
    if o.require_owner {
        eprintln!("  {y}Filter: only findings with ownership data{r}");
    }
    if let Some(a) = &o.only_agent {
        eprintln!("  Only agent: {a}");
    }
    if let Some(m) = only_marker {
        eprintln!("  Only marker: {}", isonomic_audit_core::Num::from(m));
    }

    let out = collect(&ws.store, &ids, &filters);
    for (pid, res) in &out.per_project {
        match res {
            Ok(n) => eprintln!("  [{pid}] {n} finding(s)"),
            Err(e) => eprintln!("  {d}[{pid}] skipped: {e}{r}"),
        }
    }
    let n = out.findings.len();
    match format {
        "md-dir" => {
            let res = write_md_dir(&out.findings, Path::new(o.out.as_deref().unwrap_or(".")))?;
            let stale = if res.removed_stale > 0 {
                format!(" (removed {} stale file(s))", res.removed_stale)
            } else {
                String::new()
            };
            eprintln!(
                "\n{}Exported {n} finding(s){r} → {b}{}/{r}{stale}",
                GREEN(),
                res.root.display()
            );
        }
        "sarif" => {
            let sarif = to_sarif(&out.findings, env!("CARGO_PKG_VERSION"));
            write_out(&serde_json::to_string_pretty(&sarif)?, o.out.as_deref(), n)?;
        }
        _ => write_out(&to_json_string(&out.findings), o.out.as_deref(), n)?,
    }
    if n > 0 {
        let pct = |k: usize| format!("{}%", ((k as f64 / n as f64) * 100.0).round());
        eprintln!();
        eprintln!("{b}Ownership coverage:{r}");
        eprintln!("  with assignee:    {}/{n} ({})", out.with_assignee, pct(out.with_assignee));
        eprintln!("  with owning team: {}/{n} ({})", out.with_team, pct(out.with_team));
        if out.dropped_no_owner > 0 {
            eprintln!("  {y}dropped (--require-owner): {}{r}", out.dropped_no_owner);
        }
    }
    Ok(())
}
