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
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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
    let child = Command::new(executable)
        .arg(ARGUMENT)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // What a dying run prints may quote the file it died on.
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return stopped("the analysis could not be started") };
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return stopped("the analysis could not be started");
    };
    let writer = std::thread::spawn(move || stdin.write_all(&body));
    let reader = std::thread::spawn(move || {
        let mut json = Vec::new();
        let read = stdout.take(MAX_OUTPUT_BYTES + 1).read_to_end(&mut json);
        (read.is_ok() && json.len() as u64 <= MAX_OUTPUT_BYTES).then_some(json)
    });

    let deadline = Instant::now() + TIME_LIMIT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let _ = writer.join();
    let json = reader.join().ok().flatten();
    match (status.and_then(|s| s.code()), json) {
        (Some(0), Some(json)) => Output { json, error: None },
        (Some(FAILED), Some(json)) => Output { json, error: Some("the run failed".to_owned()) },
        _ => stopped("the analysis stopped unexpectedly"),
    }
}
