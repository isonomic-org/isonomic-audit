// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! One lint run in a process of its own. C1 walks a syntax tree by
//! recursion and builds every diagnostic in memory, so a file written to
//! exhaust the stack, the memory or the clock can end the process that
//! parses it, and nothing in that process can catch it. The scan hands each
//! run to a copy of its own executable and treats a run that dies, or does
//! not finish in time, as one that failed.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use isonomic_audit_core::isolate;
use serde::{Deserialize, Serialize};

use crate::host::compilers::ProjectPathsConfig;
use crate::host::config::lint::Severity;
use crate::project::Project;
use crate::run::{Options, Output, lint, lint_syntax};

/// The argument that makes the executable serve one request.
pub const ARGUMENT: &str = "sol-worker";

/// The longest one run may take.
pub const TIME_LIMIT: Duration = Duration::from_secs(120);

/// The most diagnostics output one run may produce.
const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;

/// The exit status of a run that ended with an error of its own.
const FAILED: i32 = 3;

/// One lint run. Paths are absolute and canonical.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    /// The scanned directory: nothing outside it is read.
    pub root: PathBuf,
    /// The project the files belong to.
    pub project: PathBuf,
    pub files: Vec<PathBuf>,
    pub severities: Vec<String>,
    /// The syntax-level lints alone.
    pub syntax: bool,
}

fn stopped(why: &str) -> Output {
    Output { json: Vec::new(), error: Some(why.to_owned()) }
}

/// The run, in this process.
pub fn perform(request: &Request) -> Output {
    let Ok(severities) =
        request.severities.iter().map(|s| s.parse::<Severity>()).collect::<Result<Vec<_>, _>>()
    else {
        return stopped("unknown severity");
    };
    let project = Project::read(&request.project);
    let mut options = Options::new(request.project.clone());
    options.paths =
        ProjectPathsConfig::new(request.project.clone(), &project.test, &project.script);
    options.remappings = project.import_remappings();
    options.include_paths = project.include_paths();
    options.severity = Some(severities);
    options.boundary = Some(request.root.clone());
    if request.syntax {
        lint_syntax(&request.files, &options)
    } else {
        lint(&request.files, &options)
    }
}

/// Serves the request on standard input: the diagnostics go to standard
/// output, and the status says whether the run ended with an error.
pub fn serve() -> i32 {
    let mut text = String::new();
    let request = std::io::stdin()
        .read_to_string(&mut text)
        .ok()
        .and_then(|_| serde_json::from_str::<Request>(&text).ok());
    let Some(request) = request else { return 2 };
    let output = perform(&request);
    let mut out = std::io::stdout().lock();
    if out.write_all(&output.json).and_then(|()| out.flush()).is_err() {
        return 2;
    }
    if output.error.is_some() { FAILED } else { 0 }
}

/// The run, in a process of `executable`.
pub fn request(executable: &Path, request: &Request) -> Output {
    let Ok(body) = serde_json::to_vec(request) else { return stopped("request not written") };
    match isolate::call(executable, ARGUMENT, body, TIME_LIMIT, MAX_OUTPUT_BYTES) {
        Some((0, json)) => Output { json, error: None },
        Some((FAILED, json)) => Output { json, error: Some("the run failed".to_owned()) },
        _ => stopped("the analysis stopped unexpectedly"),
    }
}
