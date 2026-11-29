// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The per-batch prompt, and what the run learns once about the project's
//! Solidity for it: the chains for the L2 highlight and C5's protocol
//! types for the threat profiles.

use std::path::Path;

use isonomic_audit_agent::prompt::{
    AssembleParams, L2_HIGHLIGHT, assemble_prompt, batch_slugs, language_for_file,
    languages_for_batch,
};
use isonomic_audit_core::types::FileRecord;
use isonomic_audit_sol::chains::foundry_chains;
use isonomic_audit_sol::declared::detect_profiles;
use serde_json::{Map, Value};

use super::ProcessParams;

/// The per-batch prompt: the custom template plus `promptAppend`, or the
/// assembly from core, tech highlights and slug notes.
pub(crate) struct Prompts {
    pub(super) custom: Option<String>,
    pub(crate) priority_paths: Vec<String>,
    pub(super) detected_tags: Vec<String>,
    pub(super) project_info: String,
    pub(super) prompt_append: Option<String>,
    /// Set once the run's records are loaded.
    pub(super) l2_chains: Vec<String>,
    /// Set once the run's records are loaded.
    pub(super) threat_profiles: Vec<String>,
}

/// The records' Solidity files, root-relative.
pub(super) fn sol_files(all: &[FileRecord]) -> Vec<String> {
    all.iter()
        .filter(|r| language_for_file(&r.file_path) == Some("solidity"))
        .map(|r| r.file_path.clone())
        .collect()
}

impl Prompts {
    /// The chains (`[sol] chains`, else the `foundry.toml` files of the
    /// records' Solidity projects, `isonomic_audit_sol::chains`) and the
    /// protocol types (`[sol] profiles`, else detected from the records'
    /// Solidity, `isonomic_audit_sol::declared`), once per run, over
    /// `files`, the Solidity files of all the run's records. Neither is
    /// looked for with a custom template, which carries no highlights, or
    /// when no claimed file is Solidity (`has_sol`), since only Solidity
    /// batches carry them. Returns a run warning when detection failed.
    pub(super) async fn load_stack(
        &mut self,
        p: &ProcessParams,
        root: &Path,
        files: Vec<String>,
        has_sol: bool,
    ) -> Option<String> {
        let skip = self.custom.is_some() || !has_sol || files.is_empty();
        self.l2_chains = match &p.l2_chains {
            Some(chains) => chains.clone(),
            None if skip => vec![],
            None => {
                let (root, files) = (root.to_owned(), files.clone());
                tokio::task::spawn_blocking(move || foundry_chains(&root, &files))
                    .await
                    .unwrap_or_default()
            }
        };
        let detected = match &p.threat_profiles {
            Some(names) => Ok(names.clone()),
            None if skip => Ok(vec![]),
            None => {
                let (root, worker) = (root.to_owned(), p.sol_worker.clone());
                tokio::task::spawn_blocking(move || {
                    detect_profiles(&root, &files, worker.as_deref())
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
            }
        };
        match detected {
            Ok(names) => {
                self.threat_profiles = names;
                None
            }
            Err(e) => {
                self.threat_profiles = vec![];
                Some(format!(
                    "[isonomic-audit] process: threat-profile detection failed ({e}); no \
                     profiles were added; `[sol] profiles` names them instead"
                ))
            }
        }
    }

    /// The prompt for `batch`. `config` (the pass's `modelConfig`) records
    /// the chains as `l2Chains` when the prompt carries the L2 highlight,
    /// and the threat profiles it carries as `threatProfiles`.
    pub(crate) fn build(&self, batch: &[FileRecord], config: &mut Map<String, Value>) -> String {
        if let Some(t) = &self.custom {
            return match &self.prompt_append {
                Some(a) if !a.is_empty() => format!("{t}\n{a}"),
                _ => t.clone(),
            };
        }
        let slugs = batch_slugs(batch);
        let paths: Vec<&str> = batch.iter().map(|r| r.file_path.as_str()).collect();
        let langs = languages_for_batch(&paths);
        let a = assemble_prompt(&AssembleParams {
            detected_tags: &self.detected_tags,
            batch_slugs: &slugs,
            batch_languages: Some(&langs),
            project_info: Some(&self.project_info),
            prompt_append: self.prompt_append.as_deref(),
            l2_chains: &self.l2_chains,
            threat_profiles: &self.threat_profiles,
        });
        if a.meta.included_tags.contains(&L2_HIGHLIGHT.tag) {
            let names = self.l2_chains.iter().map(|c| Value::String(c.clone())).collect();
            config.insert("l2Chains".into(), Value::Array(names));
        }
        if !a.meta.threat_profiles.is_empty() {
            let names = a.meta.threat_profiles.into_iter().map(Value::String).collect();
            config.insert("threatProfiles".into(), Value::Array(names));
        }
        a.prompt
    }

    /// INFO.md goes to the investigator only with a custom template; the
    /// assembled prompt already carries it.
    pub(crate) fn info_for_agent(&self) -> &str {
        if self.custom.is_some() { &self.project_info } else { "" }
    }
}
