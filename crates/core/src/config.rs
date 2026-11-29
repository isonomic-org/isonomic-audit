// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `.isonomic-audit/audit.toml` and per-project `config.json` (port of R1's
//! `config.ts` and `load-config.ts`; Isonomic change: a TOML file instead of
//! a script, and the `ai` table of the spec's section 6).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::paths::normalise_relative;

/// Directory holding the config in a scanned repository.
pub const CONFIG_DIR: &str = ".isonomic-audit";
/// The config file's name inside [`CONFIG_DIR`].
pub const CONFIG_FILE: &str = "audit.toml";

/// One codebase the tool knows.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectDeclaration {
    pub id: String,
    /// The codebase root, relative to the config file's directory.
    pub root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_url: Option<String>,
    /// Repo context for the prompt; replaces `data/<id>/INFO.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub info_markdown: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_append: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_paths: Option<Vec<String>>,
    /// The documents that specify the code, relative to the codebase
    /// root (spec 5.10): the specification-compliance lens checks the
    /// code against them, and does not run without them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_docs: Option<Vec<String>>,
}

/// The most `specDocs` one project may list.
pub const MAX_SPEC_DOCS: usize = 16;

/// Filter on the matcher set. When `only` is set, `exclude` is ignored.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MatcherFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude: Option<Vec<String>>,
}

impl MatcherFilter {
    /// Whether a matcher with this slug runs.
    pub fn allows(&self, slug: &str) -> bool {
        if let Some(only) = &self.only {
            return only.iter().any(|s| s == slug);
        }
        !self.exclude.as_ref().is_some_and(|ex| ex.iter().any(|s| s == slug))
    }
}

/// Which model route is used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AiMode {
    /// The Isonomic AI API.
    #[default]
    Isonomic,
    /// A loopback endpoint speaking the same format, for development.
    Local,
    /// Recorded exchanges, for tests and CI.
    Replay,
}

/// Whether endpoint attestation must verify before source code is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Attestation {
    #[default]
    Required,
    Off,
}

/// The `[ai]` table. Holds the name of the key's variable, never a key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AiConfig {
    #[serde(default)]
    pub mode: AiMode,
    #[serde(default = "default_base_url")]
    pub base_url: String,
    #[serde(default = "default_api_key_env")]
    pub api_key_env: String,
    #[serde(default)]
    pub attestation: Attestation,
    /// Investigation model.
    #[serde(default)]
    pub model: String,
    /// The smaller model, for triage.
    #[serde(default)]
    pub triage_model: String,
}

/// Placeholder until the hosted service's decision record.
pub const DEFAULT_BASE_URL: &str = "https://api.isonomic.com";
pub const DEFAULT_API_KEY_ENV: &str = "ISONOMIC_API_KEY";

fn default_base_url() -> String {
    DEFAULT_BASE_URL.to_owned()
}

fn default_api_key_env() -> String {
    DEFAULT_API_KEY_ENV.to_owned()
}

impl Default for AiConfig {
    fn default() -> Self {
        AiConfig {
            mode: AiMode::default(),
            base_url: default_base_url(),
            api_key_env: default_api_key_env(),
            attestation: Attestation::default(),
            model: String::new(),
            triage_model: String::new(),
        }
    }
}

/// `[sol]`: the Solidity analyzer (spec 5.10).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SolConfig {
    /// The lint severities that run: `high`, `med`, `low`, `info`, `gas`,
    /// `code-size`. Defaults to the first three.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severities: Option<Vec<String>>,
    /// The longest the analyzer works on one scan, in seconds. Defaults
    /// to 600.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_budget_seconds: Option<u64>,
    /// The most memory one lint run may hold, in MiB, on Linux; 0 is no
    /// limit. Defaults to 4096.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_mib: Option<u64>,
    /// The chains the contracts are deployed to, from the names in
    /// [`crate::chains`]. An L2 among them adds the L2 notes to the
    /// Solidity highlight; set, even to `[]`, it replaces detection from
    /// `foundry.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chains: Option<Vec<String>>,
    /// C5's threat profiles for Solidity batches, by the names in
    /// [`crate::profiles`], the first the primary type; set, even to
    /// `[]`, it replaces detection from the source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profiles: Option<Vec<String>>,
}

/// Which files get the lens passes on top of the default pass (spec 5.10,
/// cost control).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LensScope {
    /// The default pass only.
    #[default]
    None,
    /// The files of a direct-mode run's change set; none in standard mode.
    Changed,
    /// Every file the run investigates.
    All,
}

impl LensScope {
    pub fn as_str(self) -> &'static str {
        match self {
            LensScope::None => "none",
            LensScope::Changed => "changed",
            LensScope::All => "all",
        }
    }

    /// `none`, `changed` or `all`.
    pub fn parse(s: &str) -> Option<LensScope> {
        match s {
            "none" => Some(LensScope::None),
            "changed" => Some(LensScope::Changed),
            "all" => Some(LensScope::All),
            _ => None,
        }
    }
}

/// `[process]`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessConfig {
    /// Overrides the mode's default: `changed` for a run over a diff,
    /// `all` for a full run, `none` for a run over listed files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lenses: Option<LensScope>,
}

/// The whole config file.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(default)]
    pub projects: Vec<ProjectDeclaration>,
    #[serde(default)]
    pub matchers: MatcherFilter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_thinking_level: Option<String>,
    /// The data directory, relative to the config file's directory.
    /// Defaults to `data`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<String>,
    #[serde(default)]
    pub ai: AiConfig,
    #[serde(default, skip_serializing_if = "is_default")]
    pub sol: SolConfig,
    #[serde(default, skip_serializing_if = "is_default")]
    pub process: ProcessConfig,
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// A config file and where it was found.
#[derive(Clone, Debug, PartialEq)]
pub struct LoadedConfig {
    pub config: AuditConfig,
    pub path: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: std::io::Error },
    #[error("{path}: {message}")]
    Parse { path: PathBuf, message: String },
}

impl LoadedConfig {
    /// The directory the config file is in; relative paths resolve here.
    pub fn dir(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("."))
    }

    /// The data root this config selects.
    pub fn data_root(&self) -> PathBuf {
        self.dir().join(self.config.data_dir.as_deref().unwrap_or("data"))
    }

    pub fn find_project(&self, id: &str) -> Option<&ProjectDeclaration> {
        self.config.projects.iter().find(|p| p.id == id)
    }
}

impl AuditConfig {
    pub fn parse(text: &str, path: &Path) -> Result<AuditConfig, ConfigError> {
        let config: AuditConfig = toml::from_str(text)
            .map_err(|e| ConfigError::Parse { path: path.to_owned(), message: e.to_string() })?;
        config.check().map_err(|message| ConfigError::Parse { path: path.to_owned(), message })?;
        Ok(config)
    }

    /// Each project's `specDocs` are at most [`MAX_SPEC_DOCS`] relative
    /// paths that stay inside the codebase root, lexically; reading them
    /// goes through the root jail as well.
    fn check(&self) -> Result<(), String> {
        for p in &self.projects {
            let docs = p.spec_docs.as_deref().unwrap_or_default();
            if docs.len() > MAX_SPEC_DOCS {
                return Err(format!(
                    "project {}: specDocs lists {} documents; at most {MAX_SPEC_DOCS}",
                    p.id,
                    docs.len()
                ));
            }
            for d in docs {
                if !normalise_relative(d).is_ok_and(|n| !n.is_empty()) {
                    return Err(format!(
                        "project {}: specDocs entry {d:?} must be a relative path inside the \
                         codebase root",
                        p.id
                    ));
                }
            }
        }
        if let Some(chains) = &self.sol.chains {
            crate::chains::check_chains(chains)?;
        }
        if let Some(profiles) = &self.sol.profiles {
            crate::profiles::check_profiles(profiles)?;
        }
        Ok(())
    }
}

/// Walks up from `start` to the first `.isonomic-audit/audit.toml`.
pub fn find_config_file(start: &Path) -> Option<PathBuf> {
    let mut dir = std::path::absolute(start).ok()?;
    loop {
        let candidate = dir.join(CONFIG_DIR).join(CONFIG_FILE);
        if candidate.is_file() {
            return Some(candidate);
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// Finds and parses the config, or `None` when there is no config file.
pub fn load_config(start: &Path) -> Result<Option<LoadedConfig>, ConfigError> {
    let Some(path) = find_config_file(start) else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|source| ConfigError::Io { path: path.clone(), source })?;
    let config = AuditConfig::parse(&text, &path)?;
    Ok(Some(LoadedConfig { config, path }))
}

/// Per-project `data/<id>/config.json`. Overrides the declaration.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectLocalConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority_paths: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_append: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_paths: Option<Vec<String>>,
}

impl ProjectLocalConfig {
    /// Reads `config.json` in `project_dir`. A missing or unreadable file
    /// is an empty config, as in R1.
    pub fn read(project_dir: &Path) -> ProjectLocalConfig {
        std::fs::read_to_string(project_dir.join("config.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }
}

/// A project id as R1 accepts it: a letter or digit, then up to 63 of
/// letters, digits, `.`, `_` and `-`.
pub fn validate_project_id(id: &str) -> Result<&str, String> {
    let b = id.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
    if ok {
        Ok(id)
    } else {
        Err(format!(
            "Invalid project id {id:?}: must be letters, digits, '.', '_', '-'; up to 64 chars; \
             must not start with a separator."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_spec_example() {
        let text = r#"
            dataDir = "data"
            [[projects]]
            id = "isonomic-audit"
            root = ".."
            priorityPaths = ["crates/core"]
            [matchers]
            exclude = ["noisy-one"]
            [ai]
            mode = "local"
            baseUrl = "http://127.0.0.1:8080"
            attestation = "off"
        "#;
        let c = AuditConfig::parse(text, Path::new("audit.toml")).unwrap();
        assert_eq!(c.projects[0].priority_paths.as_deref(), Some(&["crates/core".to_owned()][..]));
        assert_eq!(c.ai.mode, AiMode::Local);
        assert_eq!(c.ai.api_key_env, DEFAULT_API_KEY_ENV);
        assert!(c.matchers.allows("xss"));
        assert!(!c.matchers.allows("noisy-one"));
    }

    #[test]
    fn unknown_keys_are_refused() {
        assert!(AuditConfig::parse("[ai]\napiKey = \"x\"\n", Path::new("a")).is_err());
        assert!(AuditConfig::parse("provider = \"x\"\n", Path::new("a")).is_err());
    }

    #[test]
    fn spec_docs() {
        let one = |docs: &str| {
            let text = format!("[[projects]]\nid = \"p\"\nroot = \".\"\nspecDocs = {docs}\n");
            AuditConfig::parse(&text, Path::new("a"))
        };
        let c = one(r#"["docs/SPEC.md", "./README.md"]"#).unwrap();
        assert_eq!(c.projects[0].spec_docs.as_deref().unwrap(), ["docs/SPEC.md", "./README.md"]);
        assert_eq!(one("[]").unwrap().projects[0].spec_docs.as_deref(), Some(&[][..]));
        for bad in
            [r#"["../x.md"]"#, r#"["/etc/passwd"]"#, r#"["a/../../b"]"#, r#"["."]"#, r#"[""]"#]
        {
            let e = one(bad).unwrap_err().to_string();
            assert!(e.contains("specDocs entry"), "{bad}: {e}");
        }
        let many: Vec<String> = (0..17).map(|i| format!("\"d{i}.md\"")).collect();
        assert!(
            one(&format!("[{}]", many.join(","))).unwrap_err().to_string().contains("at most 16")
        );
        let none = AuditConfig::parse("[[projects]]\nid = \"p\"\nroot = \".\"\n", Path::new("a"));
        assert_eq!(none.unwrap().projects[0].spec_docs, None);
    }

    #[test]
    fn sol_chains() {
        let names: Vec<String> =
            crate::chains::known_chains().iter().map(|c| format!("{:?}", c.name)).collect();
        let text = format!("[sol]\nchains = [{}]\n", names.join(", "));
        let c = AuditConfig::parse(&text, Path::new("a")).unwrap();
        assert_eq!(c.sol.chains.as_ref().map(Vec::len), Some(names.len()));
        assert_eq!(
            AuditConfig::parse("[sol]\nchains = []\n", Path::new("a")).unwrap().sol.chains,
            Some(vec![])
        );
        assert_eq!(AuditConfig::parse("", Path::new("a")).unwrap().sol.chains, None);
        let e = AuditConfig::parse("[sol]\nchains = [\"nowhere\"]\n", Path::new("a")).unwrap_err();
        assert!(e.to_string().contains("unknown chain \"nowhere\""), "{e}");
        assert!(AuditConfig::parse("[sol]\nchains = \"one\"\n", Path::new("a")).is_err());
        assert!(AuditConfig::parse("[sol]\nchain = []\n", Path::new("a")).is_err());
    }

    #[test]
    fn sol_profiles() {
        let c = AuditConfig::parse("[sol]\nprofiles = [\"dex\", \"lending\"]\n", Path::new("a"));
        assert_eq!(c.unwrap().sol.profiles, Some(vec!["dex".to_owned(), "lending".to_owned()]));
        let none = AuditConfig::parse("[sol]\nprofiles = []\n", Path::new("a")).unwrap();
        assert_eq!(none.sol.profiles, Some(vec![]));
        assert_eq!(AuditConfig::parse("", Path::new("a")).unwrap().sol.profiles, None);
        let e = AuditConfig::parse("[sol]\nprofiles = [\"nft\"]\n", Path::new("a")).unwrap_err();
        assert!(e.to_string().contains("unknown profile \"nft\""), "{e}");
        assert!(AuditConfig::parse("[sol]\nprofiles = \"dex\"\n", Path::new("a")).is_err());
    }

    #[test]
    fn process_lenses() {
        let c = AuditConfig::parse("[process]\nlenses = \"changed\"\n", Path::new("a")).unwrap();
        assert_eq!(c.process.lenses, Some(LensScope::Changed));
        assert_eq!(AuditConfig::parse("", Path::new("a")).unwrap().process.lenses, None);
        assert!(AuditConfig::parse("[process]\nlenses = \"some\"\n", Path::new("a")).is_err());
        assert!(AuditConfig::parse("[process]\nlens = \"all\"\n", Path::new("a")).is_err());
        for s in [LensScope::None, LensScope::Changed, LensScope::All] {
            assert_eq!(LensScope::parse(s.as_str()), Some(s));
        }
    }

    #[test]
    fn only_wins_over_exclude() {
        let f = MatcherFilter { only: Some(vec!["a".into()]), exclude: Some(vec!["a".into()]) };
        assert!(f.allows("a"));
        assert!(!f.allows("b"));
    }

    #[test]
    fn project_ids() {
        assert!(validate_project_id("my-app_1.0").is_ok());
        for bad in ["", ".hidden", "../x", "a/b", "a b", &"x".repeat(65)] {
            assert!(validate_project_id(bad).is_err(), "{bad}");
        }
    }
}
