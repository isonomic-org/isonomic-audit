// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Data-directory layout and path safety (port of R1's `paths.ts`, plus the
//! root jail every path from config, a model or a diff goes through).
//!
//! ```text
//! <data root>/<projectId>/
//!   project.json  INFO.md  config.json
//!   files/<source path>.json   runs/<runId>.json   reports/
//!   context/<source path>.json
//! ```

use std::path::{Component, Path, PathBuf};

use thiserror::Error;

/// Environment variable that overrides the data root.
pub const DATA_ROOT_ENV: &str = "ISONOMIC_AUDIT_DATA_ROOT";

/// The data root inside a scanned repository (Isonomic change: R1 uses
/// `data`).
pub const DEFAULT_DATA_ROOT: &str = ".isonomic-audit/data";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PathError {
    #[error("Invalid {label}: {reason}")]
    Invalid { label: String, reason: String },
    #[error("path escapes the project root: {0}")]
    Escapes(String),
}

fn invalid(label: &str, reason: impl Into<String>) -> PathError {
    PathError::Invalid { label: label.to_owned(), reason: reason.into() }
}

/// Rejects an empty name, `.`, `..`, a NUL byte, any separator and an
/// absolute path. Used for project and run IDs.
pub fn assert_safe_segment(name: &str, label: &str) -> Result<(), PathError> {
    if name.is_empty() {
        return Err(invalid(label, "must be a non-empty string"));
    }
    if name == "." || name == ".." {
        return Err(invalid(label, format!("{name:?}")));
    }
    if name.contains('\0') {
        return Err(invalid(label, "contains null byte"));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(invalid(label, "contains path separator"));
    }
    if Path::new(name).is_absolute() {
        return Err(invalid(label, "must not be absolute"));
    }
    Ok(())
}

/// A relative path with `/` separators: no `..`, `.` or empty segment, no
/// backslash, no NUL, not absolute.
pub fn assert_safe_file_path(file_path: &str) -> Result<(), PathError> {
    let label = "filePath";
    if file_path.is_empty() {
        return Err(invalid(label, "must be a non-empty string"));
    }
    if file_path.contains('\0') {
        return Err(invalid(label, "contains null byte"));
    }
    if file_path.contains('\\') {
        return Err(invalid(label, "contains backslash"));
    }
    if file_path.starts_with('/') || Path::new(file_path).is_absolute() {
        return Err(invalid(label, "must not be absolute"));
    }
    for part in file_path.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(invalid(label, format!("contains \"{part}\" segment")));
        }
    }
    Ok(())
}

/// The data root and the paths under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataRoot(PathBuf);

impl DataRoot {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        DataRoot(path.into())
    }

    /// `$ISONOMIC_AUDIT_DATA_ROOT`, else the configured directory, else
    /// [`DEFAULT_DATA_ROOT`].
    pub fn from_env(configured: Option<&str>) -> Self {
        match std::env::var(DATA_ROOT_ENV) {
            Ok(v) if !v.is_empty() => DataRoot::new(v),
            _ => DataRoot::new(configured.unwrap_or(DEFAULT_DATA_ROOT)),
        }
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn data_dir(&self, project_id: &str) -> Result<PathBuf, PathError> {
        assert_safe_segment(project_id, "projectId")?;
        Ok(self.0.join(project_id))
    }

    pub fn project_config_path(&self, project_id: &str) -> Result<PathBuf, PathError> {
        Ok(self.data_dir(project_id)?.join("project.json"))
    }

    pub fn files_dir(&self, project_id: &str) -> Result<PathBuf, PathError> {
        Ok(self.data_dir(project_id)?.join("files"))
    }

    pub fn file_record_path(
        &self,
        project_id: &str,
        file_path: &str,
    ) -> Result<PathBuf, PathError> {
        mirror(self.files_dir(project_id)?, file_path)
    }

    /// The context-building pass's cache (spec 5.10), one file per source
    /// file, laid out as the file records are.
    pub fn context_dir(&self, project_id: &str) -> Result<PathBuf, PathError> {
        Ok(self.data_dir(project_id)?.join("context"))
    }

    pub fn context_record_path(
        &self,
        project_id: &str,
        file_path: &str,
    ) -> Result<PathBuf, PathError> {
        mirror(self.context_dir(project_id)?, file_path)
    }

    pub fn runs_dir(&self, project_id: &str) -> Result<PathBuf, PathError> {
        Ok(self.data_dir(project_id)?.join("runs"))
    }

    pub fn run_meta_path(&self, project_id: &str, run_id: &str) -> Result<PathBuf, PathError> {
        assert_safe_segment(run_id, "runId")?;
        Ok(self.runs_dir(project_id)?.join(format!("{run_id}.json")))
    }

    pub fn reports_dir(&self, project_id: &str) -> Result<PathBuf, PathError> {
        Ok(self.data_dir(project_id)?.join("reports"))
    }

    fn report_path(
        &self,
        project_id: &str,
        run_id: Option<&str>,
        ext: &str,
    ) -> Result<PathBuf, PathError> {
        if let Some(id) = run_id {
            assert_safe_segment(id, "runId")?;
        }
        let name = match run_id {
            Some(id) => format!("report-{id}.{ext}"),
            None => format!("report.{ext}"),
        };
        Ok(self.reports_dir(project_id)?.join(name))
    }

    pub fn report_json_path(
        &self,
        project_id: &str,
        run_id: Option<&str>,
    ) -> Result<PathBuf, PathError> {
        self.report_path(project_id, run_id, "json")
    }

    pub fn report_md_path(
        &self,
        project_id: &str,
        run_id: Option<&str>,
    ) -> Result<PathBuf, PathError> {
        self.report_path(project_id, run_id, "md")
    }

    pub fn debug_dir(&self, project_id: &str) -> Result<PathBuf, PathError> {
        Ok(self.data_dir(project_id)?.join("debug"))
    }
}

/// `file_path` (checked) as `<dir>/<file_path>.json`.
fn mirror(dir: PathBuf, file_path: &str) -> Result<PathBuf, PathError> {
    assert_safe_file_path(file_path)?;
    let mut p = dir;
    for part in file_path.split('/') {
        p.push(part);
    }
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    p.set_file_name(format!("{name}.json"));
    Ok(p)
}

/// Lexically normalises `rel` (which may use `\` or `/`) to a relative
/// path, refusing anything that is absolute or climbs above its start.
pub fn normalise_relative(rel: &str) -> Result<String, PathError> {
    let unified = rel.replace('\\', "/");
    if unified.contains('\0') {
        return Err(PathError::Escapes(rel.to_owned()));
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in Path::new(&unified).components() {
        match comp {
            Component::Normal(p) => parts.push(p.to_str().unwrap_or("")),
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(PathError::Escapes(rel.to_owned()));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(PathError::Escapes(rel.to_owned()));
            }
        }
    }
    Ok(parts.join("/"))
}

/// Resolves `rel` under `root` and proves it stays there: the path is
/// normalised lexically, then every existing ancestor is resolved through
/// symlinks and must still be inside the resolved root.
pub fn jail(root: &Path, rel: &str) -> Result<PathBuf, PathError> {
    let norm = normalise_relative(rel)?;
    let real_root =
        root.canonicalize().map_err(|_| PathError::Escapes(root.display().to_string()))?;
    let candidate = if norm.is_empty() { real_root.clone() } else { real_root.join(&norm) };
    // Resolve the longest existing prefix; the rest cannot be a symlink.
    let mut existing = candidate.as_path();
    let mut tail = Vec::new();
    loop {
        if existing.symlink_metadata().is_ok() {
            break;
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name.to_owned());
                existing = parent;
            }
            _ => return Err(PathError::Escapes(rel.to_owned())),
        }
    }
    let resolved = existing.canonicalize().map_err(|_| PathError::Escapes(rel.to_owned()))?;
    if !resolved.starts_with(&real_root) {
        return Err(PathError::Escapes(rel.to_owned()));
    }
    let mut out = resolved;
    for name in tail.into_iter().rev() {
        out.push(name);
    }
    Ok(out)
}
