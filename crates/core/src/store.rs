// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The record store: projects, file records and run metadata on disk
//! (port of the I/O half of R1's `run.ts`).
//!
//! Every write is a temp file plus rename. A record or run read from disk
//! is written back with its keys in the order it was read, so reading and
//! writing without a change leaves the file byte-for-byte the same.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::atomic::atomic_write;
use crate::clock::{Clock, SystemClock, iso_from_ms, ms_from_iso};
use crate::finding_id::ensure_finding_ids;
use crate::paths::{DataRoot, PathError};
use crate::schema::{salvage_file_record, to_pretty_json_like};
use crate::types::{FileRecord, ProjectConfig, RunMeta, RunPhase, RunStats};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: std::io::Error },
    #[error("{path}: {message}")]
    Invalid { path: PathBuf, message: String },
    #[error("{0}")]
    Other(String),
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> StoreError + '_ {
    move |source| StoreError::Io { path: path.to_owned(), source }
}

/// A store over one data root.
pub struct Store {
    root: DataRoot,
    clock: Arc<dyn Clock>,
    /// The key layout of every file read, so a rewrite keeps it.
    layouts: Mutex<HashMap<PathBuf, Arc<Value>>>,
    /// Warnings raised while reading, for callers and tests.
    warnings: Mutex<Vec<String>>,
}

impl Store {
    pub fn new(root: DataRoot) -> Self {
        Store::with_clock(root, Arc::new(SystemClock))
    }

    pub fn with_clock(root: DataRoot, clock: Arc<dyn Clock>) -> Self {
        Store { root, clock, layouts: Mutex::new(HashMap::new()), warnings: Mutex::new(Vec::new()) }
    }

    pub fn root(&self) -> &DataRoot {
        &self.root
    }

    pub fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }

    pub fn now_iso(&self) -> String {
        iso_from_ms(self.clock.now_ms())
    }

    fn warn(&self, message: String) {
        tracing::warn!("{message}");
        self.warnings.lock().unwrap_or_else(|e| e.into_inner()).push(message);
    }

    /// Takes the warnings raised so far.
    pub fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut *self.warnings.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn remember(&self, path: &Path, raw: Value) {
        self.layouts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(path.to_owned(), Arc::new(raw));
    }

    fn layout(&self, path: &Path) -> Option<Arc<Value>> {
        self.layouts.lock().unwrap_or_else(|e| e.into_inner()).get(path).cloned()
    }

    fn write_json<T: serde::Serialize>(
        &self,
        path: &Path,
        value: &T,
        mode: Option<u32>,
    ) -> Result<(), StoreError> {
        let layout = self.layout(path);
        let text = to_pretty_json_like(value, layout.as_deref())
            .map_err(|e| StoreError::Other(e.to_string()))?;
        atomic_write(path, text.as_bytes(), mode).map_err(io_err(path))?;
        if let Ok(v) = serde_json::from_str::<Value>(&text) {
            self.remember(path, v);
        }
        Ok(())
    }

    fn read_json(&self, path: &Path) -> Result<Value, StoreError> {
        let text = fs::read_to_string(path).map_err(io_err(path))?;
        serde_json::from_str(&text)
            .map_err(|e| StoreError::Invalid { path: path.to_owned(), message: e.to_string() })
    }

    // --- Projects ---

    /// Loads `project.json`, creating or repairing it. The root path is
    /// updated to `root_path`, and the GitHub URL is detected when missing.
    pub fn ensure_project(
        &self,
        project_id: &str,
        root_path: &Path,
    ) -> Result<ProjectConfig, StoreError> {
        let path = self.root.project_config_path(project_id)?;
        let abs = std::path::absolute(root_path).map_err(io_err(root_path))?;
        let abs_s = abs.display().to_string();
        if path.exists()
            && let Ok(raw) = self.read_json(&path)
            && let Ok(mut config) = serde_json::from_value::<ProjectConfig>(raw.clone())
        {
            self.remember(&path, raw);
            let mut changed = false;
            if config.root_path != abs_s {
                config.root_path = abs_s.clone();
                changed = true;
            }
            if config.github_url.is_none() {
                config.github_url = detect_github_url(&abs);
                changed |= config.github_url.is_some();
            }
            if changed {
                self.write_json(&path, &config, Some(0o600))?;
            }
            return Ok(config);
        }
        // A truncated or invalid project.json is generated state: rebuild it.
        let config = ProjectConfig {
            project_id: project_id.to_owned(),
            root_path: abs_s,
            created_at: self.now_iso(),
            github_url: detect_github_url(&abs),
            extra: Default::default(),
        };
        self.write_json(&path, &config, Some(0o600))?;
        Ok(config)
    }

    pub fn read_project_config(&self, project_id: &str) -> Result<ProjectConfig, StoreError> {
        let path = self.root.project_config_path(project_id)?;
        let raw = self.read_json(&path)?;
        let config = serde_json::from_value(raw.clone())
            .map_err(|e| StoreError::Invalid { path: path.clone(), message: e.to_string() })?;
        self.remember(&path, raw);
        Ok(config)
    }

    // --- Runs ---

    pub fn write_run_meta(&self, meta: &RunMeta) -> Result<(), StoreError> {
        let path = self.root.run_meta_path(&meta.project_id, &meta.run_id)?;
        self.write_json(&path, meta, None)
    }

    pub fn read_run_meta(&self, project_id: &str, run_id: &str) -> Result<RunMeta, StoreError> {
        let path = self.root.run_meta_path(project_id, run_id)?;
        let raw = self.read_json(&path)?;
        let meta = serde_json::from_value(raw.clone())
            .map_err(|e| StoreError::Invalid { path: path.clone(), message: e.to_string() })?;
        self.remember(&path, raw);
        Ok(meta)
    }

    /// Marks a run finished and merges in `stats`, as R1's `completeRun`.
    pub fn complete_run(
        &self,
        project_id: &str,
        run_id: &str,
        phase: RunPhase,
        stats: Option<&RunStats>,
    ) -> Result<(), StoreError> {
        let mut meta = self.read_run_meta(project_id, run_id)?;
        meta.phase = phase;
        meta.completed_at = Some(self.now_iso());
        if let Some(s) = stats {
            merge_stats(&mut meta.stats, s);
        }
        self.write_run_meta(&meta)
    }

    /// Every readable run, newest first. Malformed metadata is skipped.
    pub fn list_runs(&self, project_id: &str) -> Result<Vec<RunMeta>, StoreError> {
        let dir = self.root.runs_dir(project_id)?;
        let Ok(entries) = fs::read_dir(&dir) else {
            return Ok(Vec::new());
        };
        let mut metas = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let is_json = path.extension().is_some_and(|e| e == "json");
            if !is_json || !entry.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            if let Ok(raw) = self.read_json(&path)
                && let Ok(meta) = serde_json::from_value::<RunMeta>(raw)
            {
                metas.push(meta);
            }
        }
        metas.sort_by_key(|m| std::cmp::Reverse(ms_from_iso(&m.created_at).unwrap_or(i64::MIN)));
        Ok(metas)
    }

    // --- File records ---

    fn parse_record(&self, path: &Path, raw: Value) -> Option<FileRecord> {
        match salvage_file_record(&raw) {
            Err(e) => {
                self.warn(format!(
                    "[isonomic-audit] skipping invalid file record {}: {e}",
                    path.display()
                ));
                None
            }
            Ok(s) => {
                for d in &s.dropped_findings {
                    self.warn(format!(
                        "[isonomic-audit] dropping malformed finding #{} in {}: {}",
                        d.index,
                        path.display(),
                        d.issues
                    ));
                }
                self.remember(path, raw);
                let mut record = s.record;
                // Backfilled in memory; persisted on the next write.
                ensure_finding_ids(&mut record);
                Some(record)
            }
        }
    }

    fn load_record_file(&self, path: &Path) -> Option<FileRecord> {
        let raw = match self.read_json(path) {
            Ok(raw) => raw,
            Err(e) => {
                self.warn(format!(
                    "[isonomic-audit] skipping unreadable file record {}: {e}",
                    path.display()
                ));
                return None;
            }
        };
        self.parse_record(path, raw)
    }

    /// The record for one source file, or `None` when there is none or it
    /// cannot be used (with a warning).
    pub fn read_file_record(
        &self,
        project_id: &str,
        file_path: &str,
    ) -> Result<Option<FileRecord>, StoreError> {
        let path = self.root.file_record_path(project_id, file_path)?;
        if !path.exists() {
            return Ok(None);
        }
        Ok(self.load_record_file(&path))
    }

    pub fn write_file_record(&self, record: &FileRecord) -> Result<(), StoreError> {
        let path = self.root.file_record_path(&record.project_id, &record.file_path)?;
        self.write_json(&path, record, None)
    }

    /// Every usable record of a project, salvaging per finding.
    pub fn load_all_file_records(&self, project_id: &str) -> Result<Vec<FileRecord>, StoreError> {
        let dir = self.root.files_dir(project_id)?;
        let mut out = Vec::new();
        let mut stack = vec![dir];
        while let Some(d) = stack.pop() {
            let Ok(entries) = fs::read_dir(&d) else { continue };
            let mut entries: Vec<_> = entries.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries.into_iter().rev() {
                let path = entry.path();
                let Ok(kind) = entry.file_type() else { continue };
                if kind.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "json")
                    && let Some(r) = self.load_record_file(&path)
                {
                    out.push(r);
                }
            }
        }
        out.sort_by(|a, b| a.file_path.cmp(&b.file_path));
        Ok(out)
    }
}

/// `Object.assign(meta.stats, stats)`: every field set in `from` wins.
pub fn merge_stats(into: &mut RunStats, from: &RunStats) {
    macro_rules! take {
        ($($f:ident),*) => { $( if from.$f.is_some() { into.$f = from.$f; } )* };
    }
    take!(
        files_scanned,
        candidates_found,
        files_processed,
        findings_count,
        total_cost_usd,
        total_input_tokens,
        total_output_tokens,
        total_duration_ms,
        findings_revalidated,
        true_positives,
        false_positives,
        fixed,
        uncertain,
        duplicates
    );
    for (k, v) in &from.extra {
        into.extra.insert(k.clone(), v.clone());
    }
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// `https://github.com/<owner>/<repo>/blob/<branch>` from the origin
/// remote, or `None` when the root is not a GitHub checkout.
pub fn detect_github_url(root: &Path) -> Option<String> {
    let remote = git(root, &["remote", "get-url", "origin"])?;
    let branch = git(root, &["rev-parse", "--abbrev-ref", "HEAD"])?;
    let https = match remote.strip_prefix("git@github.com:") {
        Some(rest) => format!("https://github.com/{rest}"),
        None => remote,
    };
    let https = https.strip_suffix(".git").map(str::to_owned).unwrap_or(https);
    https.contains("github.com").then(|| format!("{https}/blob/{branch}"))
}
