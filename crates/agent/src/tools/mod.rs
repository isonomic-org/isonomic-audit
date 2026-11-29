// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The agent's tools: `read_file`, `search`, `find_files`, `list_dir`,
//! `git_log`, `git_show` and `git_blame` (spec 5.4), and `sol_entry_points`
//! (spec 5.10).
//!
//! Every tool reads only. Paths go through the core jail, which resolves
//! symlinks and refuses anything that leaves the project root. Paths with a
//! `.git` segment are refused too, because a checkout's `.git/config` can
//! hold a credential. Every result is capped at [`Caps::max_bytes`] and
//! truncated with [`TRUNCATED`]. Arguments are validated against the
//! tool's schema; unknown fields are refused.

mod cap;
mod fs;
mod git;
mod sol;
mod spec;

use std::path::{Path, PathBuf};
use std::time::Duration;

use isonomic_audit_core::paths::{PathError, jail, normalise_relative};
use isonomic_audit_model::protocol::ToolSpec;
use serde::de::DeserializeOwned;
use serde_json::Value;

pub use cap::{TRUNCATED, cap};
pub use fs::AGENT_IGNORE;
pub use git::hardened as hardened_git;

/// Size limits for tool results. All are configuration (spec 5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caps {
    /// Bytes of text one tool result may carry.
    pub max_bytes: usize,
    /// Lines `read_file` returns when no range is given.
    pub read_lines: usize,
    /// Files larger than this are not read or searched.
    pub max_file_bytes: u64,
    /// Matches `search` reports.
    pub search_matches: usize,
    /// Paths `find_files` and entries `list_dir` report.
    pub list_entries: usize,
    /// Commits `git_log` reports.
    pub log_commits: usize,
    /// Wall-clock limit on one git subprocess.
    pub git_timeout: Duration,
}

impl Default for Caps {
    fn default() -> Self {
        Caps {
            max_bytes: 32 * 1024,
            read_lines: 400,
            max_file_bytes: 2 * 1024 * 1024,
            search_matches: 200,
            list_entries: 500,
            log_commits: 20,
            git_timeout: Duration::from_secs(30),
        }
    }
}

/// What a tool returns to the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutput {
    pub text: String,
    pub is_error: bool,
}

impl ToolOutput {
    fn ok(text: String) -> Self {
        ToolOutput { text, is_error: false }
    }

    fn err(text: impl Into<String>) -> Self {
        ToolOutput { text: text.into(), is_error: true }
    }
}

/// The tool set for one project root.
#[derive(Debug, Clone)]
pub struct ToolBox {
    root: PathBuf,
    caps: Caps,
    /// Serves C1's parse for `sol_entry_points` in a process of its own.
    sol_worker: Option<PathBuf>,
}

/// The tool names, in the order the specs list them.
pub const TOOL_NAMES: &[&str] = &[
    "read_file",
    "search",
    "find_files",
    "list_dir",
    "git_log",
    "git_show",
    "git_blame",
    "sol_entry_points",
];

impl ToolBox {
    /// Fails when `root` does not resolve to a directory.
    pub fn new(root: &Path, caps: Caps) -> std::io::Result<Self> {
        let root = root.canonicalize()?;
        if !root.is_dir() {
            return Err(std::io::Error::other("project root is not a directory"));
        }
        Ok(ToolBox { root, caps, sol_worker: None })
    }

    /// Parses for `sol_entry_points` in a process of `executable`, which
    /// must serve the sol crate's `entry_points::ARGUMENT`. Without one the
    /// parse runs in this process.
    pub fn with_sol_worker(mut self, executable: Option<PathBuf>) -> Self {
        self.sol_worker = executable;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Recent commits touching one path, for the revalidation prompt.
    pub fn recent_history(&self, path: &str) -> Option<String> {
        git::recent_history(self, path)
    }

    pub fn caps(&self) -> &Caps {
        &self.caps
    }

    /// The JSON-schema specs sent to the model.
    pub fn specs(&self) -> Vec<ToolSpec> {
        spec::specs()
    }

    /// Runs one tool call. Never panics on model input: a bad name, bad
    /// arguments or a refused path come back as an error result.
    pub fn call(&self, name: &str, input: &Value) -> ToolOutput {
        let out = match name {
            "read_file" => args(input).and_then(|a| fs::read_file(self, a)),
            "search" => args(input).and_then(|a| fs::search(self, a)),
            "find_files" => args(input).and_then(|a| fs::find_files(self, a)),
            "list_dir" => args(input).and_then(|a| fs::list_dir(self, a)),
            "git_log" => args(input).and_then(|a| git::log(self, a)),
            "git_show" => args(input).and_then(|a| git::show(self, a)),
            "git_blame" => args(input).and_then(|a| git::blame(self, a)),
            "sol_entry_points" => args(input).and_then(|a| sol::entry_points(self, a)),
            other => Err(format!("unknown tool: {}", cap::clip(other, 64))),
        };
        match out {
            Ok(text) => ToolOutput::ok(cap(&text, self.caps.max_bytes)),
            Err(e) => ToolOutput::err(cap(&e, 2048)),
        }
    }

    /// The model's path, normalised and jailed. Returns the normalised
    /// relative path and the resolved absolute one.
    fn resolve(&self, rel: &str) -> Result<(String, PathBuf), String> {
        let refused = || format!("path is outside the project root: {}", cap::clip(rel, 200));
        let norm = normalise_relative(rel).map_err(|_| refused())?;
        if is_git_internal(&norm) {
            return Err(format!("path is not readable: {}", cap::clip(rel, 200)));
        }
        let abs = jail(&self.root, &norm).map_err(|e| match e {
            PathError::Escapes(_) | PathError::Invalid { .. } => refused(),
        })?;
        // The jail resolved symlinks; refuse a link that lands in `.git`.
        if let Ok(inside) = abs.strip_prefix(&self.root) {
            let inside = inside.to_string_lossy().replace('\\', "/");
            if is_git_internal(&inside) {
                return Err(format!("path is not readable: {}", cap::clip(rel, 200)));
            }
        }
        Ok((norm, abs))
    }
}

/// Whether a normalised relative path names a `.git` directory or
/// anything under one.
pub(crate) fn is_git_internal(norm: &str) -> bool {
    norm.split('/').any(|s| s.eq_ignore_ascii_case(".git"))
}

fn args<T: DeserializeOwned>(input: &Value) -> Result<T, String> {
    let input = if input.is_null() { Value::Object(Default::default()) } else { input.clone() };
    serde_json::from_value(input).map_err(|e| format!("invalid arguments: {e}"))
}
