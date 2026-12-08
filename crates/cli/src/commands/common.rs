// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the commands that run the investigator share: the model and its
//! config, the client, noise tiers, progress lines and the interrupt.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use isonomic_audit_agent::investigator::{ChatInvestigator, LoopConfig};
use isonomic_audit_core::config::{LensScope, ProjectDeclaration};
use isonomic_audit_core::registry::{AgentProgress, NoiseTier, ProgressKind};
use isonomic_audit_model::{ClientConfig, ModelClient, TRUSTED_HOST_ENV, build_client};
use isonomic_audit_pipeline::{FileSources, ProcessProgress, ProgressType};
use serde_json::{Map, Value};

use crate::style::{BOLD, CYAN, DIM, GREEN, RED, RESET};
use crate::workspace::Workspace;

pub const THINKING_LEVELS: [&str; 5] = ["minimal", "low", "medium", "high", "xhigh"];

pub fn parse_csv(v: Option<&str>) -> Vec<String> {
    v.map(|s| s.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect())
        .unwrap_or_default()
}

/// Which files get lens passes: `--lenses`, else `[process] lenses`, else
/// the mode's default (spec 5.10): `changed` for a run over a diff (the
/// pull request job), `all` for a full run (a hand-run audit), `none` for
/// a run over listed files.
pub fn lens_scope(ws: &Workspace, flag: Option<&str>, sources: &FileSources) -> Result<LensScope> {
    pick_lens_scope(flag, ws.config.as_ref().and_then(|c| c.config.process.lenses), sources)
}

fn pick_lens_scope(
    flag: Option<&str>,
    configured: Option<LensScope>,
    sources: &FileSources,
) -> Result<LensScope> {
    if let Some(f) = flag {
        return LensScope::parse(f)
            .with_context(|| format!("--lenses must be one of none, changed, all, got \"{f}\""));
    }
    if let Some(s) = configured {
        return Ok(s);
    }
    Ok(if sources.diff.is_some() || sources.diff_staged || sources.diff_working {
        LensScope::Changed
    } else if sources.is_direct() {
        LensScope::None
    } else {
        LensScope::All
    })
}

/// The investigator and what goes with it.
pub struct Agent {
    pub model: String,
    /// The investigator config map: `model`, `maxTurns`, `thinkingLevel`.
    pub config: Map<String, Value>,
    pub investigator: Arc<ChatInvestigator>,
    pub noise_tier: Arc<dyn Fn(&str) -> NoiseTier + Send + Sync>,
    /// The project's entry in audit.toml.
    pub decl: Option<ProjectDeclaration>,
}

pub struct AgentFlags<'a> {
    pub model: Option<&'a str>,
    pub max_turns: Option<u32>,
    pub thinking_level: Option<&'a str>,
    pub replay: Option<&'a str>,
}

/// Model from `--model`, else `defaultModel`, else `ai.model`, and the
/// client for it.
pub fn client(
    ws: &Workspace,
    model: Option<&str>,
    replay: Option<&str>,
) -> Result<(String, Arc<dyn ModelClient>)> {
    let audit = ws.config.as_ref().map(|c| &c.config);
    let ai = audit.map(|c| c.ai.clone()).unwrap_or_default();
    let model = model
        .map(str::to_owned)
        .or_else(|| audit.and_then(|c| c.default_model.clone()))
        .or_else(|| (!ai.model.is_empty()).then(|| ai.model.clone()))
        .context("no model configured: pass --model or set ai.model in audit.toml")?;
    let client = build_client(
        &ai,
        &ClientConfig {
            model: Some(model.clone()),
            replay_file: replay.map(PathBuf::from),
            context_tokens: None,
            trusted_host: std::env::var(TRUSTED_HOST_ENV).ok(),
        },
    )?;
    Ok((model, client))
}

pub fn agent(ws: &Workspace, project_id: &str, root: &Path, f: &AgentFlags<'_>) -> Result<Agent> {
    let audit = ws.config.as_ref().map(|c| &c.config);
    let thinking = f
        .thinking_level
        .map(str::to_owned)
        .or_else(|| audit.and_then(|c| c.default_thinking_level.clone()));
    if let Some(t) = &thinking
        && !THINKING_LEVELS.contains(&t.as_str())
    {
        bail!("--thinking-level must be one of {}, got \"{t}\"", THINKING_LEVELS.join(", "));
    }
    let (model, client) = client(ws, f.model, f.replay)?;
    let mut config = Map::new();
    config.insert("model".into(), Value::String(model.clone()));
    if let Some(n) = f.max_turns {
        config.insert("maxTurns".into(), Value::from(n));
    }
    if let Some(t) = thinking {
        config.insert("thinkingLevel".into(), Value::String(t));
    }
    let debug_store = Arc::clone(&ws.store);
    // The Solidity entry-point tool parses in a process of its own.
    let loop_config =
        LoopConfig { sol_worker: std::env::current_exe().ok(), ..LoopConfig::default() };
    let investigator = ChatInvestigator::new(client, loop_config)
        .with_debug_dir(move |pid| debug_store.root().debug_dir(pid).ok());
    let matchers = crate::commands::scan::registry(ws, root)?;
    let tiers: HashMap<String, NoiseTier> =
        matchers.iter().map(|m| (m.slug().to_owned(), m.noise_tier())).collect();
    let analyzers = crate::commands::scan::analyzers(ws)?;
    Ok(Agent {
        model,
        config,
        investigator: Arc::new(investigator),
        noise_tier: Arc::new(move |s| {
            tiers
                .get(s)
                .copied()
                .or_else(|| analyzers.iter().find_map(|a| a.noise_tier(s)))
                .unwrap_or(NoiseTier::Normal)
        }),
        decl: ws.config.as_ref().and_then(|c| c.find_project(project_id).cloned()),
    })
}

/// Whether this runs under CI: `CI` or `GITHUB_ACTIONS` set to anything
/// but empty, `0` or `false`.
pub fn under_ci(env: impl Fn(&str) -> Option<String>) -> bool {
    ["CI", "GITHUB_ACTIONS"].iter().any(|k| {
        env(k).is_some_and(|v| !matches!(v.trim().to_lowercase().as_str(), "" | "0" | "false"))
    })
}

/// One line of an agent's progress.
pub fn log_agent(ap: &AgentProgress) {
    let (r, d) = (RESET(), DIM());
    match ap.kind {
        ProgressKind::Started => eprintln!("  {}>{r} {}", GREEN(), ap.message),
        ProgressKind::Thinking => eprintln!("  {d}  {}{r}", ap.message),
        ProgressKind::ToolUse => eprintln!("  {}  tool:{r} {}", CYAN(), ap.message),
        ProgressKind::Complete => eprintln!("  {}  {}{r}", GREEN(), ap.message),
        ProgressKind::Error => eprintln!("  {}  {}{r}", RED(), ap.message),
    }
}

pub fn log_progress(p: ProcessProgress) {
    let (b, r, d) = (BOLD(), RESET(), DIM());
    match p.kind {
        ProgressType::BatchStarted => eprintln!(
            "{b}Batch {}/{}{r}: {}",
            p.batch_index.unwrap_or(0) + 1,
            p.total_batches.unwrap_or(0),
            p.message
        ),
        ProgressType::AgentProgress => {
            if let Some(ap) = &p.agent_progress {
                log_agent(ap);
            }
        }
        ProgressType::BatchComplete => eprintln!("  {}\n", p.message),
        ProgressType::AllComplete => eprintln!("  {d}{}{r}", p.message),
    }
}

/// Resolves on SIGINT or SIGTERM; `true` for SIGTERM.
pub async fn interrupted() -> bool {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut int), Ok(mut term)) =
            (signal(SignalKind::interrupt()), signal(SignalKind::terminate()))
        else {
            return std::future::pending().await;
        };
        tokio::select! {
            _ = int.recv() => false,
            _ = term.recv() => true,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lens_scope_precedence_and_defaults() {
        let standard = FileSources::default();
        let diff = FileSources { diff: Some("origin/main".into()), ..Default::default() };
        let staged = FileSources { diff_staged: true, ..Default::default() };
        let files = FileSources { files: vec!["a.sol".into()], ..Default::default() };
        let pick = |f, c, s| pick_lens_scope(f, c, s).unwrap();
        assert_eq!(pick(None, None, &standard), LensScope::All);
        assert_eq!(pick(None, None, &diff), LensScope::Changed);
        assert_eq!(pick(None, None, &staged), LensScope::Changed);
        assert_eq!(pick(None, None, &files), LensScope::None);
        assert_eq!(pick(None, Some(LensScope::None), &standard), LensScope::None);
        assert_eq!(pick(Some("all"), Some(LensScope::None), &diff), LensScope::All);
        assert!(pick_lens_scope(Some("some"), None, &diff).is_err());
    }
}
