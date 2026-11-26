// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `init`: R1's `registerProject` (shared by its `init` and `init-project`).
//!
//! Isonomic change: there is no separate workspace or package install.
//! With an `audit.toml` above the current directory the project is added
//! to it; otherwise `<target-root>/.isonomic-audit/audit.toml` is created.
//! R1's interactive setup (agent, model, credentials, SETUP.md) is the
//! Milestone 6 `setup` and is not part of this command.

use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use isonomic_audit_core::config::{CONFIG_DIR, CONFIG_FILE, find_config_file, validate_project_id};
use isonomic_audit_core::paths::{DATA_ROOT_ENV, DataRoot};
use isonomic_audit_core::store::Store;
use isonomic_audit_scanner::declarative::matchers_dir;

use crate::style::{BOLD, CYAN, DIM, GREEN, RESET};
use crate::workspace::require_existing_dir;

/// The marker R1 leaves in INFO.md until setup fills it in.
pub const INFO_SETUP_INCOMPLETE_MARKER: &str = "<!-- isonomic-audit:setup-incomplete -->";

pub fn run(target_root: Option<&str>, id: Option<&str>, force: bool) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let target = require_existing_dir(Path::new(target_root.unwrap_or(".")), "<target-root>")?;
    let target = target.canonicalize().unwrap_or(target);
    let base = target.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let id = validate_project_id(id.unwrap_or(&base)).map_err(anyhow::Error::msg)?.to_owned();

    let (config_path, created) = match find_config_file(&cwd) {
        Some(p) => (p, false),
        None => (target.join(CONFIG_DIR).join(CONFIG_FILE), true),
    };
    let config_dir = config_path.parent().expect("config file has a directory").to_owned();
    if created {
        fs::create_dir_all(&config_dir)
            .with_context(|| format!("creating {}", config_dir.display()))?;
    }
    let config_dir = config_dir.canonicalize().unwrap_or(config_dir);
    let existing = if created { String::new() } else { fs::read_to_string(&config_path)? };
    let config = isonomic_audit_core::config::AuditConfig::parse(&existing, &config_path)?;
    let data_root = std::env::var(DATA_ROOT_ENV)
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| config_dir.join(config.data_dir.as_deref().unwrap_or("data")));
    let store = Store::new(DataRoot::new(&data_root));

    let project_dir = store.root().data_dir(&id)?;
    let data_exists = fs::read_dir(&project_dir).is_ok_and(|mut d| d.next().is_some());
    let in_config = config.projects.iter().any(|p| p.id == id);
    if (data_exists || in_config) && !force {
        bail!(
            "Project \"{id}\" already exists in this workspace ({} occupied).\n  \
             Pass --force to overwrite, or pick a different --id.",
            if data_exists { "data dir" } else { "config" }
        );
    }

    let root_rel = relative(&config_dir, &target);
    store.ensure_project(&id, &target)?;
    fs::create_dir_all(&project_dir)?;
    let info = project_dir.join("INFO.md");
    if !info.exists() || force {
        fs::write(&info, info_md_template(&id))?;
    }
    let matchers = matchers_dir(&target);
    fs::create_dir_all(&matchers)?;
    if !in_config {
        let mut text = if created { config_header() } else { existing };
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&format!(
            "[[projects]]\nid = {}\nroot = {}\n",
            toml_str(&id),
            toml_str(&root_rel)
        ));
        fs::write(&config_path, text)?;
    }

    let (b, r, d, c, g) = (BOLD(), RESET(), DIM(), CYAN(), GREEN());
    println!("{g}Registered{r} {b}{id}{r} {d}({}){r}", target.display());
    println!("  {d}Config:{r}   {}", config_path.display());
    println!("  {d}Context:{r}  {}", info.display());
    println!("  {d}Matchers:{r} {}", matchers.display());
    println!();
    println!("{b}Next{r}");
    println!("  Fill in {} so every investigation knows the codebase.", info.display());
    println!("  {c}isonomic-audit scan --project-id {id}{r}");
    Ok(())
}

fn config_header() -> String {
    "# Isonomic Audit configuration. Paths are relative to this directory.\n".to_owned()
}

/// A TOML basic string.
fn toml_str(s: &str) -> String {
    serde_json::to_string(s).expect("string serialises")
}

/// `path.relative(from, to)` with POSIX separators.
fn relative(from: &Path, to: &Path) -> String {
    let f: Vec<Component<'_>> = from.components().collect();
    let t: Vec<Component<'_>> = to.components().collect();
    let common = f.iter().zip(&t).take_while(|(a, b)| a == b).count();
    let mut parts: Vec<String> = vec!["..".to_owned(); f.len() - common];
    parts.extend(t[common..].iter().map(|c| c.as_os_str().to_string_lossy().into_owned()));
    if parts.is_empty() { ".".to_owned() } else { parts.join("/") }
}

fn info_md_template(id: &str) -> String {
    format!(
        "# {id}

{INFO_SETUP_INCOMPLETE_MARKER}

> Replace each section. Target 50–100 lines total. INFO.md is injected
> into every AI scan batch — verbose context dilutes signal.

## What this codebase does

<one paragraph: what the app does, what stack, what users it serves>

## Auth shape

<the 3–5 most important auth primitives BY NAME. The scanner doesn't
need every helper — just enough to recognize when one is missing>

## Threat model

<2–4 sentences: what an attacker would want, ranked by impact.
Skip generic security boilerplate>

## Project-specific patterns to flag

<3–5 patterns unique to THIS codebase, one example each. Avoid
generic CWE categories — built-in matchers cover those>

## Known false-positives

<3–5 paths/patterns that look risky but are intentional —
fork-specific stubs, dev fixtures, intended-public endpoints>
"
    )
}

#[cfg(test)]
mod tests {
    use super::relative;
    use std::path::Path;

    #[test]
    fn relative_paths() {
        assert_eq!(relative(Path::new("/a/b/.isonomic-audit"), Path::new("/a/b")), "..");
        assert_eq!(relative(Path::new("/a/w"), Path::new("/a/b/c")), "../b/c");
        assert_eq!(relative(Path::new("/a"), Path::new("/a")), ".");
    }
}
