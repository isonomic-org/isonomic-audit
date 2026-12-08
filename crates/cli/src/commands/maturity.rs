// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `report --maturity` (Isonomic addition, from C6's code maturity
//! assessment): the readiness report for a Solidity project's external
//! auditors, written as `maturity.md` and `maturity.json` under the
//! project's `reports/`. It runs one model pass, so it is run by hand: it
//! refuses under CI (`CI` or `GITHUB_ACTIONS` set) unless `--allow-ci` is
//! given. The ratings never change the exit code; it exits 1 only when the
//! model pass gave no usable answer (the facts are still written). The two
//! documents are replaced together (`write_pair`).

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use isonomic_audit_core::registry::CancelToken;
use isonomic_audit_core::shutdown;
use isonomic_audit_pipeline::maturity::render::{json, markdown, overall};
use isonomic_audit_pipeline::maturity::{MaturityParams, maturity, solidity_tags};

use super::common::{self, AgentFlags, interrupted, log_agent};
use crate::style::{BOLD, DIM, GREEN, RED, RESET, YELLOW};
use crate::workspace::Workspace;

/// The flags only `--maturity` takes.
#[derive(Debug, Default, clap::Args)]
pub struct Flags {
    /// With --maturity: run even when CI or GITHUB_ACTIONS is set
    #[arg(long, requires = "maturity")]
    pub allow_ci: bool,
    /// With --maturity: model to use (default: defaultModel, else ai.model in audit.toml)
    #[arg(long, requires = "maturity")]
    pub model: Option<String>,
    /// With --maturity: max conversation turns for the pass (default: 40)
    #[arg(long, requires = "maturity")]
    pub max_turns: Option<u32>,
    /// With --maturity: reasoning effort: minimal, low, medium, high, or xhigh
    #[arg(long, requires = "maturity")]
    pub thinking_level: Option<String>,
    /// With --maturity: the pass gives its answer once it has cost this many dollars
    #[arg(long, value_name = "USD", requires = "maturity")]
    pub max_cost_usd: Option<f64>,
    /// With --maturity: the pass gives its answer once it has used this many tokens
    #[arg(long, value_name = "N", requires = "maturity")]
    pub max_tokens: Option<u64>,
    /// With --maturity: stop the pass after this long, such as 900, 15m or 2h
    #[arg(long, value_name = "DURATION", requires = "maturity")]
    pub max_duration: Option<String>,
    /// With --maturity: override rootPath from project.json
    #[arg(long, requires = "maturity")]
    pub root: Option<String>,
    /// Recorded exchanges to answer from (ai.mode = "replay")
    #[arg(long, value_name = "PATH", hide = true, requires = "maturity")]
    pub replay: Option<String>,
}

/// Refuses under CI unless allowed.
pub(crate) fn refuse_ci(allow: bool, env: impl Fn(&str) -> Option<String>) -> Result<()> {
    if !allow && common::under_ci(env) {
        bail!(
            "report --maturity runs a model pass and is run by hand; CI or GITHUB_ACTIONS is set. \
             Pass --allow-ci to run it anyway"
        );
    }
    Ok(())
}

/// Writes both documents so they stay a pair: each goes to a temporary
/// file beside it first, and only when both are written are they renamed
/// into place, the JSON first. A failed write replaces neither; a failed
/// rename of the JSON leaves the old Markdown, and the error says so.
pub(crate) fn write_pair(json: &Path, json_text: &str, md: &Path, md_text: &str) -> Result<()> {
    let tmp = |p: &Path| {
        p.with_file_name(format!(".{}.tmp", p.file_name().unwrap_or_default().to_string_lossy()))
    };
    let (tj, tm) = (tmp(json), tmp(md));
    let written = std::fs::write(&tj, json_text).and_then(|()| std::fs::write(&tm, md_text));
    let renamed = written.and_then(|()| std::fs::rename(&tj, json));
    if let Err(e) = renamed {
        let _ = std::fs::remove_file(&tj);
        let _ = std::fs::remove_file(&tm);
        bail!("could not write {}: {e}; neither report was replaced", json.display());
    }
    if let Err(e) = std::fs::rename(&tm, md) {
        let _ = std::fs::remove_file(&tm);
        bail!("could not write {}: {e}; {} is newer than it", md.display(), json.display());
    }
    Ok(())
}

/// Runs `report --maturity`. Returns the process exit code.
pub fn run(project_id: Option<&str>, f: &Flags) -> Result<i32> {
    refuse_ci(f.allow_ci, |k| std::env::var(k).ok())?;
    let max_duration = f.max_duration.as_deref().map(super::process::parse_duration).transpose()?;
    let ws = Workspace::load()?;
    let project_id = ws.project_id(project_id)?;
    let project = ws.store.read_project_config(&project_id).with_context(|| {
        format!("project \"{project_id}\" has no data yet; run `isonomic-audit scan` first")
    })?;
    solidity_tags(&ws.store, &project_id)?;
    let root = f.root.clone().unwrap_or_else(|| project.root_path.clone());
    let agent = common::agent(
        &ws,
        &project_id,
        std::path::Path::new(&root),
        &AgentFlags {
            model: f.model.as_deref(),
            max_turns: f.max_turns,
            thinking_level: f.thinking_level.as_deref(),
            replay: f.replay.as_deref(),
        },
    )?;
    let (b, r, d) = (BOLD(), RESET(), DIM());
    eprintln!("{b}Code maturity{r} report for project {b}{project_id}{r}");
    eprintln!("  Agent: isonomic ({})", agent.model);
    eprintln!();
    let params = MaturityParams {
        store: Arc::clone(&ws.store),
        project_id: project_id.clone(),
        investigator: agent.investigator,
        model: agent.model,
        config: agent.config,
        root_override: f.root.as_ref().map(Into::into),
        budgets: isonomic_audit_pipeline::Budgets {
            max_cost_usd: f.max_cost_usd,
            max_tokens: f.max_tokens,
            max_duration,
            require_usage: false,
        },
        cancel: CancelToken::new(),
        sol_worker: std::env::current_exe().ok(),
        on_progress: Some(Arc::new(|a| log_agent(&a))),
    };
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let result = rt.block_on(async {
        tokio::select! {
            o = maturity(params) => Ok(o),
            sig = interrupted() => Err(sig),
        }
    });
    let out = match result {
        Ok(o) => o?,
        Err(sigterm) => {
            shutdown::flush();
            eprintln!("{}Interrupted.{r} No report written.", RED());
            return Ok(shutdown::signal_exit_code(sigterm));
        }
    };
    let now = ws.store.now_iso();
    let dir = ws.store.root().reports_dir(&project_id)?;
    std::fs::create_dir_all(&dir)?;
    let (md_path, json_path) = (dir.join("maturity.md"), dir.join("maturity.json"));
    let json_text = serde_json::to_string_pretty(&json(&out, &now))? + "\n";
    write_pair(&json_path, &json_text, &md_path, &markdown(&out, &now))?;

    let p = &out.pass;
    eprintln!();
    if let Some(a) = &out.answer {
        for c in &a.ratings {
            eprintln!("  {:<34} {} ({}/4)", c.category.title, c.rating.title(), c.rating.score());
        }
        for c in &a.unrated {
            eprintln!("  {:<34} {d}not rated{r}", c.title);
        }
        if let Some((avg, n)) = overall(&out) {
            eprintln!("  {b}Overall{r}: {avg:.1} / 4.0 ({n} of 9 rated)");
        }
    }
    let cost = p.cost_usd.map(|c| format!(", ${c:.4}")).unwrap_or_default();
    eprintln!(
        "  {d}Model pass: {} turn(s), {} input and {} output tokens{cost}{r}",
        p.turns, p.input_tokens, p.output_tokens
    );
    if p.cost_unenforced {
        eprintln!(
            "  {}The model API reported no price; the cost limit could not be enforced.{r}",
            YELLOW()
        );
    }
    if let Some(l) = &p.limit {
        eprintln!(
            "  {}The pass reached its {l}; the ratings come from its final answer.{r}",
            YELLOW()
        );
    }
    if let Some(why) = p.status.reason() {
        eprintln!("{}No ratings ({}):{r} {why}", RED(), p.status.as_str());
        eprintln!("  {d}The facts from the store are written; re-run for the ratings.{r}");
    } else {
        eprintln!("{}Code maturity report written.{r}", GREEN());
    }
    eprintln!("  {}", md_path.display());
    eprintln!("  {}", json_path.display());
    Ok(if p.status.rated() { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::refuse_ci;

    #[test]
    fn ci_refuses_unless_allowed() {
        let env = |set: &'static [(&'static str, &'static str)]| {
            move |k: &str| set.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
        };
        assert!(refuse_ci(false, env(&[])).is_ok());
        assert!(refuse_ci(false, env(&[("CI", "true")])).is_err());
        assert!(refuse_ci(false, env(&[("GITHUB_ACTIONS", "1")])).is_err());
        assert!(refuse_ci(false, env(&[("CI", "false"), ("GITHUB_ACTIONS", "0")])).is_ok());
        assert!(refuse_ci(true, env(&[("CI", "true")])).is_ok(), "--allow-ci wins");
    }
}
