// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `revalidate`: port of R1's `commands/revalidate.ts`. Exits 1 on a
//! quota stop or when a requested finding got no verdict. With `--fail-on`
//! (Isonomic addition) it also exits 1 when a finding at or above that
//! severity is left standing: not revalidated as false positive, fixed or
//! duplicate. `--public` keeps paths and titles out of the log. After the
//! verdicts, variant passes look for the root causes the run confirmed
//! elsewhere in the project, for findings of a hand-run audit only.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use isonomic_audit_core::shutdown;
use isonomic_audit_core::types::{FileRecord, Severity, Verdict};
use isonomic_audit_pipeline::{RevalidateOptions, revalidate};
use isonomic_audit_report::severity_rank;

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
    /// Stop when the run's estimated cost reaches this many dollars
    #[arg(long, value_name = "USD")]
    pub max_cost_usd: Option<f64>,
    /// Stop when the run has used this many model tokens
    #[arg(long, value_name = "N")]
    pub max_tokens: Option<u64>,
    /// Stop after this long, such as 900, 15m or 2h
    #[arg(long, value_name = "DURATION")]
    pub max_duration: Option<String>,
    /// Share one budget with the other commands of a job: the first command creates PATH from its own limits, later ones run under what is left
    #[arg(long, value_name = "PATH")]
    pub budget_file: Option<String>,
    /// Exit 1 when a finding at or above this severity is still standing after revalidation
    #[arg(long, value_name = "SEVERITY")]
    pub fail_on: Option<String>,
    /// Variant passes per run, one per root cause confirmed in a hand-run audit's findings; 0 turns them off (default: 5, or 0 when CI or GITHUB_ACTIONS is set)
    #[arg(long, value_name = "N")]
    pub max_variant_passes: Option<usize>,
    /// Public repository: log counts only, no paths or titles
    #[arg(long)]
    pub public: bool,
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
    let fail_on = o.fail_on.as_deref().map(severity).transpose().map_err(|_| {
        anyhow::anyhow!(
            "--fail-on must be one of CRITICAL, HIGH, MEDIUM, HIGH_BUG, BUG, LOW, got \"{}\"",
            o.fail_on.as_deref().unwrap_or_default()
        )
    })?;
    let max_duration = o.max_duration.as_deref().map(super::process::parse_duration).transpose()?;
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
    if let Some(f) = o.filter.as_ref().filter(|_| !o.public) {
        eprintln!("  Filter: {f}");
    }
    if !only_slugs.is_empty() {
        eprintln!("  Only slugs: {}", only_slugs.join(", "));
    }
    if !skip_slugs.is_empty() {
        eprintln!("  Skip slugs: {}", skip_slugs.join(", "));
    }
    let own = isonomic_audit_pipeline::Budgets {
        max_cost_usd: o.max_cost_usd,
        max_tokens: o.max_tokens,
        max_duration,
        require_usage: false,
    };
    let budget = super::budget::open(&ws, o.budget_file.as_deref(), own)?;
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
    p.budgets = budget.budgets;
    p.spend = budget.spend.clone();
    p.max_variant_passes = variant_passes(o.max_variant_passes, |k| std::env::var(k).ok());
    p.enrich = Some(isonomic_audit_pipeline::enrich_fn(Arc::clone(&ws.store)));
    // The agent's progress names files and tools; a public log gets none of it.
    p.on_progress = if o.public { None } else { Some(Arc::new(log_progress)) };

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let result = rt.block_on(async {
        tokio::select! {
            r = revalidate(p) => Ok(r),
            sig = interrupted() => Err(sig),
        }
    });
    // Whatever ended the run, what it spent goes to the budget file.
    budget.record();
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
    if out.variant_passes > 0 || out.variant_root_causes_skipped > 0 {
        let mut extra = String::new();
        if out.variant_root_causes_skipped > 0 {
            extra += &format!(", {} root cause(s) over the cap", out.variant_root_causes_skipped);
        }
        if out.variant_errors > 0 {
            extra += &format!(", {} failed", out.variant_errors);
        }
        eprintln!(
            "  {d}Variant passes: {} ({} variant finding(s){extra}){r}",
            out.variant_passes, out.variant_findings
        );
    }
    // A warning can name a path; a public log gets the count only.
    match out.warnings.len() {
        0 => {}
        n if o.public => eprintln!("  {y}{n} variant-phase warning(s){r}"),
        _ => out.warnings.iter().for_each(|w| eprintln!("  {y}{w}{r}")),
    }
    if let Some(why) = out.stopped.as_ref().filter(|w| w.quota().is_none()) {
        eprintln!("{}{why}.{r} {d}Verdicts written so far are kept; re-run to finish.{r}", RED());
        return Ok(1);
    }
    if let Some(q) = out.stopped.as_ref().and_then(|w| w.quota()) {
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
        let listed = if o.public { 0 } else { 20 };
        for u in out.unresolved.iter().take(listed) {
            eprintln!("  {}-{r} {} {d}{}{r} \"{}\"", RED(), u.file_path, u.finding_id, u.title);
        }
        if !o.public && out.unresolved.len() > 20 {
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
    if let Some(min) = fail_on {
        let records = ws.store.load_all_file_records(&project_id)?;
        let standing = standing(&records, min);
        eprintln!();
        if standing > 0 {
            eprintln!(
                "{}{standing} finding(s) at or above {} still standing — exiting 1{r}",
                RED(),
                min.as_str()
            );
            return Ok(1);
        }
        eprintln!("{}No standing findings at or above {}.{r}", GREEN(), min.as_str());
    }
    Ok(0)
}

/// `--max-variant-passes`, else 0 under CI, else the default.
pub(crate) fn variant_passes(flag: Option<usize>, env: impl Fn(&str) -> Option<String>) -> usize {
    let ci = common::under_ci(env);
    flag.unwrap_or(if ci { 0 } else { isonomic_audit_pipeline::DEFAULT_MAX_VARIANT_PASSES })
}

/// Findings at or above `min` not revalidated as false positive, fixed or
/// duplicate. A finding with no verdict counts.
pub(crate) fn standing(records: &[FileRecord], min: Severity) -> usize {
    records
        .iter()
        .flat_map(|r| &r.findings)
        .filter(|f| severity_rank(f.severity) <= severity_rank(min))
        .filter(|f| {
            !matches!(
                f.revalidation.as_ref().map(|v| v.verdict),
                Some(Verdict::FalsePositive | Verdict::Fixed | Verdict::Duplicate)
            )
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::variant_passes;

    #[test]
    fn variant_passes_default_to_off_under_ci() {
        let env = |set: &'static [(&'static str, &'static str)]| {
            move |k: &str| set.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
        };
        assert_eq!(variant_passes(None, env(&[])), 5);
        assert_eq!(variant_passes(None, env(&[("CI", "true")])), 0);
        assert_eq!(variant_passes(None, env(&[("GITHUB_ACTIONS", "true")])), 0);
        assert_eq!(variant_passes(None, env(&[("CI", "1")])), 0);
        assert_eq!(variant_passes(None, env(&[("CI", "false"), ("GITHUB_ACTIONS", "")])), 5);
        assert_eq!(variant_passes(Some(2), env(&[("CI", "true")])), 2, "the flag wins");
        assert_eq!(variant_passes(Some(0), env(&[])), 0);
    }
}
