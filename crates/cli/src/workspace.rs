// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Config, data root and project resolution (R1's `load-config.ts`,
//! `resolve-project-id.ts`, `require-dir.ts` and scan's root lookup).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use isonomic_audit_core::config::{
    AuditConfig, CONFIG_DIR, CONFIG_FILE, LoadedConfig, load_config, validate_project_id,
};
use isonomic_audit_core::paths::DataRoot;
use isonomic_audit_core::store::Store;

/// The file `--config` names, set once at start-up.
static CONFIG_OVERRIDE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Reads the config from `file` instead of looking for one.
pub fn set_config_file(file: PathBuf) {
    let _ = CONFIG_OVERRIDE.set(file);
}

/// The config read from `file`. Relative paths in it (project roots,
/// `dataDir`) resolve as if it were `.isonomic-audit/audit.toml` in `cwd`,
/// so a copy kept outside the checkout describes the checkout.
pub fn load_config_file(file: &Path, cwd: &Path) -> Result<LoadedConfig> {
    let text = std::fs::read_to_string(file)
        .with_context(|| format!("--config: reading {}", file.display()))?;
    let config = AuditConfig::parse(&text, file)?;
    Ok(LoadedConfig { config, path: cwd.join(CONFIG_DIR).join(CONFIG_FILE) })
}

/// The loaded config (if any) and the store it selects.
pub struct Workspace {
    pub config: Option<LoadedConfig>,
    pub store: std::sync::Arc<Store>,
}

impl Workspace {
    /// Finds `.isonomic-audit/audit.toml` from the current directory up.
    /// The data root is `$ISONOMIC_AUDIT_DATA_ROOT`, else the config's
    /// `dataDir` (relative to the config), else `.isonomic-audit/data`.
    /// With `--config`, that file is read instead and nothing is looked up.
    pub fn load() -> Result<Workspace> {
        let cwd = std::env::current_dir().context("reading the current directory")?;
        let config = match CONFIG_OVERRIDE.get() {
            Some(file) => Some(load_config_file(file, &cwd)?),
            None => load_config(&cwd)?,
        };
        let configured = config.as_ref().map(|c| c.data_root().to_string_lossy().into_owned());
        let store = std::sync::Arc::new(Store::new(DataRoot::from_env(configured.as_deref())));
        Ok(Workspace { config, store })
    }

    fn stored_projects(&self) -> Vec<String> {
        isonomic_audit_report::export::list_project_ids(&self.store)
            .into_iter()
            .filter(|id| validate_project_id(id).is_ok())
            .collect()
    }

    /// R1's `resolveProjectId`.
    pub fn project_id(&self, provided: Option<&str>) -> Result<String> {
        if let Some(id) = provided {
            return Ok(validate_project_id(id).map_err(anyhow::Error::msg)?.to_owned());
        }
        let projects = self.config.as_ref().map(|c| c.config.projects.as_slice()).unwrap_or(&[]);
        match projects {
            [one] => Ok(validate_project_id(&one.id).map_err(anyhow::Error::msg)?.to_owned()),
            // Isonomic change: with nothing declared, the one project the
            // data directory holds is used, so the commands that follow a
            // direct-mode run find the project it created.
            [] if self.stored_projects().len() == 1 => Ok(self.stored_projects().remove(0)),
            [] => bail!(
                "No --project-id specified and no projects found in {CONFIG_DIR}/{CONFIG_FILE}.\n  \
                 Run `isonomic-audit init` to register a codebase, or add an entry to\n  \
                 the projects list in your existing {CONFIG_FILE}."
            ),
            many => {
                let ids = many.iter().map(|p| p.id.as_str()).collect::<Vec<_>>().join(", ");
                bail!(
                    "Multiple projects in {CONFIG_FILE}: {ids}.\n  Pass --project-id <id> to pick one."
                )
            }
        }
    }

    /// R1's `resolveScanRoot`: `--root`, else the config's declared root,
    /// else the root a prior run recorded.
    pub fn scan_root(&self, project_id: &str, root: Option<&str>) -> Result<PathBuf> {
        if let Some(r) = root {
            return require_existing_dir(Path::new(r), "--root");
        }
        if let Some(c) = &self.config
            && let Some(p) = c.find_project(project_id)
        {
            let resolved = c.dir().join(&p.root);
            return require_existing_dir(
                &resolved,
                &format!("{CONFIG_FILE} ({})", c.path.display()),
            );
        }
        let pj = self.store.root().project_config_path(project_id)?;
        if pj.exists()
            && let Ok(stored) = self.store.read_project_config(project_id)
        {
            return require_existing_dir(
                Path::new(&stored.root_path),
                &format!("{}:rootPath", pj.display()),
            );
        }
        bail!(
            "No root path for project \"{project_id}\".\n  Pass --root <path>, or add the project to {CONFIG_FILE}:\n    \
             [[projects]]\n    id = \"{project_id}\"\n    root = \"<path>\""
        )
    }
}

/// A project and root for `process` direct mode: R1's
/// `resolveProjectIdForDirect`. Never fails for a missing project; the
/// bool says the project is new and will be created.
pub fn direct_project(
    ws: &Workspace,
    provided: Option<&str>,
    root: Option<&str>,
) -> Result<(String, PathBuf, bool)> {
    let cwd = std::env::current_dir().context("reading the current directory")?;
    let config_dir = ws.config.as_ref().map_or(cwd.clone(), |c| normalize(&cwd.join(c.dir())));
    let resolve = |r: &str| normalize(&config_dir.join(r));
    let projects = ws.config.as_ref().map(|c| c.config.projects.as_slice()).unwrap_or(&[]);
    if let Some(id) = provided {
        let id = validate_project_id(id).map_err(anyhow::Error::msg)?.to_owned();
        let declared = projects.iter().find(|p| p.id == id);
        if let (Some(d), None) = (declared, root) {
            return Ok((id, resolve(&d.root), false));
        }
        let path = root.map_or(config_dir.clone(), |r| normalize(&cwd.join(r)));
        return Ok((id, path, declared.is_none()));
    }
    match projects {
        [one] => {
            let id = validate_project_id(&one.id).map_err(anyhow::Error::msg)?.to_owned();
            return Ok((id, resolve(&one.root), false));
        }
        [] => {}
        many => {
            let ids = many.iter().map(|p| p.id.as_str()).collect::<Vec<_>>().join(", ");
            bail!(
                "Multiple projects in {CONFIG_FILE}: {ids}.\n  Pass --project-id <id> to pick one."
            )
        }
    }
    let path = root.map_or(cwd.clone(), |r| normalize(&cwd.join(r)));
    let base = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let sanitized: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '-' })
        .take(64)
        .collect();
    let safe = sanitized.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    let id = if safe.is_empty() { "isonomic-audit-target" } else { safe };
    Ok((validate_project_id(id).map_err(anyhow::Error::msg)?.to_owned(), path, true))
}

/// R1's `requireExistingDir`: the absolute, existing directory.
pub fn require_existing_dir(p: &Path, label: &str) -> Result<PathBuf> {
    let abs = std::path::absolute(p).with_context(|| format!("{label}: {}", p.display()))?;
    match std::fs::metadata(&abs) {
        Ok(m) if m.is_dir() => Ok(normalize(&abs)),
        Ok(_) => bail!("{label}: {} is not a directory", abs.display()),
        Err(_) => bail!("{label}: {} does not exist", abs.display()),
    }
}

/// `path.resolve`'s lexical `.`/`..` removal.
pub fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_from_an_explicit_path() {
        let tmp = tempfile::tempdir().unwrap();
        let (elsewhere, cwd) = (tmp.path().join("base"), tmp.path().join("checkout"));
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::create_dir_all(cwd.join(CONFIG_DIR)).unwrap();
        // The checkout's own file is not read.
        std::fs::write(cwd.join(CONFIG_DIR).join(CONFIG_FILE), "[ai]\nbaseUrl = \"https://a\"\n")
            .unwrap();
        let file = elsewhere.join("audit.toml");
        std::fs::write(&file, "[[projects]]\nid = \"p\"\nroot = \"..\"\n").unwrap();
        let loaded = load_config_file(&file, &cwd).unwrap();
        assert_eq!(loaded.config.ai.base_url, isonomic_audit_core::config::DEFAULT_BASE_URL);
        assert_eq!(loaded.dir(), cwd.join(CONFIG_DIR));
        assert_eq!(loaded.data_root(), cwd.join(CONFIG_DIR).join("data"));
        assert_eq!(normalize(&loaded.dir().join(&loaded.config.projects[0].root)), cwd);
        // An empty file is the built-in defaults.
        std::fs::write(&file, "").unwrap();
        let empty = load_config_file(&file, &cwd).unwrap();
        assert!(empty.config.projects.is_empty());
        assert!(load_config_file(&elsewhere.join("missing.toml"), &cwd).is_err());
        std::fs::write(&file, "unknown = 1\n").unwrap();
        assert!(load_config_file(&file, &cwd).is_err());
    }
}
