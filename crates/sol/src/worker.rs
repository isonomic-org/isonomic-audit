// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! One lint run in a process of its own. C1 walks a syntax tree by
//! recursion and builds every diagnostic in memory, so a file written to
//! exhaust the stack, the memory or the clock can end the process that
//! parses it, and nothing in that process can catch it. The scan hands each
//! run to a copy of its own executable and treats a run that dies, or does
//! not finish in time, as one that failed.
//!
//! The run watches itself from a thread of its own: on Unix it ends when
//! the process that started it is gone, so a scan that is killed does not
//! leave it running, and on Linux it ends when it holds more memory than
//! its limit.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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
pub const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;

/// The most memory one run may hold resident, on Linux: well above what
/// linting a large project takes, well below a CI runner's memory.
pub const MEMORY_LIMIT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// The exit status of a run that ended with an error of its own.
const FAILED: i32 = 3;

/// The exit status of a run its watchdog ended for its memory.
const OVER_MEMORY: i32 = 4;

/// The exit status of a run its watchdog ended for its parent being gone.
const ORPHANED: i32 = 5;

/// What one run in a process of its own may take.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Limits {
    pub time: Duration,
    pub output: u64,
    /// Resident bytes, on Linux; `None` is no limit.
    pub memory: Option<u64>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { time: TIME_LIMIT, output: MAX_OUTPUT_BYTES, memory: Some(MEMORY_LIMIT_BYTES) }
    }
}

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
    /// The most resident bytes the run may hold; set from [`Limits`].
    #[serde(default)]
    pub memory_limit: Option<u64>,
}

/// How a run came out.
#[derive(Debug)]
pub enum Ended {
    /// It finished: its diagnostics.
    Done(Output),
    /// It ended with an error of its own, such as an import that does not
    /// resolve.
    Failed,
    /// It died or wrote more than allowed.
    Stopped,
    /// It went over its memory limit.
    OverMemory,
    /// It was still running at its time limit, and was stopped.
    TimedOut,
    /// No process could be started for it.
    NotStarted,
    /// It was not run: the time allowed was spent, or an earlier run could
    /// not be started.
    NotReached,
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
    let limit = watchdog::start();
    let mut text = String::new();
    let request = std::io::stdin()
        .read_to_string(&mut text)
        .ok()
        .and_then(|_| serde_json::from_str::<Request>(&text).ok());
    let Some(request) = request else { return 2 };
    if let Some(bytes) = request.memory_limit {
        limit.store(bytes, std::sync::atomic::Ordering::Relaxed);
        if watchdog::over(bytes) {
            return OVER_MEMORY;
        }
    }
    let output = perform(&request);
    let mut out = std::io::stdout().lock();
    if out.write_all(&output.json).and_then(|()| out.flush()).is_err() {
        return 2;
    }
    if output.error.is_some() { FAILED } else { 0 }
}

/// The run, in a process of `executable`, within `limits`.
pub fn request(executable: &Path, request: &Request, limits: &Limits) -> Ended {
    let request = Request { memory_limit: limits.memory, ..request.clone() };
    let Ok(body) = serde_json::to_vec(&request) else { return Ended::Stopped };
    let started = Instant::now();
    let Some(outcome) = isolate::run(executable, ARGUMENT, body, limits.time, limits.output) else {
        return Ended::NotStarted;
    };
    match outcome.status {
        Some(0) => Ended::Done(Output { json: outcome.output, error: None }),
        Some(FAILED) => Ended::Failed,
        Some(OVER_MEMORY) => Ended::OverMemory,
        // Cut off at the output cap, whenever that was.
        None if outcome.output.len() as u64 >= limits.output => Ended::Stopped,
        None if started.elapsed() >= limits.time => Ended::TimedOut,
        _ => Ended::Stopped,
    }
}

/// The run's watch on itself. The limit it is handed is in resident
/// bytes, 0 for none; it is checked every few milliseconds, so a run can
/// go past it by what it allocates in that time.
#[cfg(unix)]
pub mod watchdog {
    use std::os::unix::process::parent_id;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    /// Starts the watch: the process ends when its parent changes, which
    /// is when the one that started it is gone, or when it is
    /// [`over`] the limit stored in what this returns.
    pub fn start() -> Arc<AtomicU64> {
        let limit = Arc::new(AtomicU64::new(0));
        let parent = parent_id();
        let watched = limit.clone();
        std::thread::spawn(move || {
            loop {
                if parent_id() != parent {
                    std::process::exit(super::ORPHANED);
                }
                if over(watched.load(Ordering::Relaxed)) {
                    std::process::exit(super::OVER_MEMORY);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        limit
    }

    /// Whether this process holds more than `limit` bytes resident; never
    /// for 0, nor where that cannot be read.
    pub fn over(limit: u64) -> bool {
        limit > 0 && resident().is_some_and(|bytes| bytes > limit)
    }

    /// The bytes this process holds resident, on Linux.
    pub fn resident() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let kib = status.lines().find_map(|line| line.strip_prefix("VmRSS:"))?;
        let kib: u64 = kib.trim().strip_suffix("kB")?.trim().parse().ok()?;
        Some(kib * 1024)
    }
}

/// No watch where there is no way to keep one.
#[cfg(not(unix))]
pub mod watchdog {
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;

    pub fn start() -> Arc<AtomicU64> {
        Arc::new(AtomicU64::new(0))
    }

    pub fn over(_limit: u64) -> bool {
        false
    }

    pub fn resident() -> Option<u64> {
        None
    }
}
