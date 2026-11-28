// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Rust project analyzer (spec 5.10): C8's detectors over the Rust
//! sources and Cargo files of a project that touches a chain or holds
//! keys, each hit a candidate for the scanner. Never fails a scan: a file
//! that cannot be read or parsed is left out and named in the notes.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use isonomic_audit_core::CandidateMatch;
use isonomic_audit_core::isolate::read_inside;
use isonomic_audit_core::registry::{MatcherGate, NoiseTier, ProjectAnalyzer};

use crate::detectors::{AVOID_UNSAFE_BLOCK, Severity, detector};
use crate::source::MAX_HITS;
use crate::worker::{MAX_SOURCE_BYTES, Request, Response, TIME_LIMIT, perform, wanted};

/// The prefix of every slug the analyzer produces.
pub const PREFIX: &str = "rs-";

/// Names a checkout of the advisory database for the
/// known-vulnerabilities detector. The operator's, never the scanned
/// repository's; without it that detector does not run.
pub const ADVISORY_DB_ENV: &str = "ISONOMIC_AUDIT_ADVISORY_DB";

/// The longest the analyzer works on one project. Files it has not
/// reached by then are left out and named in the notes.
pub const TIME_BUDGET: Duration = Duration::from_secs(600);

static GATE: MatcherGate =
    MatcherGate { tech: &["rust-chain"], sentinel_files: &[], sentinel_contains: None };

#[derive(Default)]
pub struct RsAnalyzer {
    /// The executable that serves a batch in a process of its own.
    worker: Option<PathBuf>,
    advisory_db: Option<PathBuf>,
    budget: Option<Duration>,
    notes: Mutex<Vec<String>>,
}

impl RsAnalyzer {
    /// The advisory database comes from [`ADVISORY_DB_ENV`].
    pub fn new() -> RsAnalyzer {
        let advisory_db = std::env::var_os(ADVISORY_DB_ENV).map(PathBuf::from);
        RsAnalyzer { advisory_db: advisory_db.filter(|p| p.is_dir()), ..RsAnalyzer::default() }
    }

    /// Runs each batch in a process of `executable`, which must serve
    /// [`crate::worker::ARGUMENT`]. Without it batches run in-process.
    pub fn with_worker(mut self, executable: Option<PathBuf>) -> RsAnalyzer {
        self.worker = executable;
        self
    }

    pub fn with_advisory_db(mut self, database: Option<PathBuf>) -> RsAnalyzer {
        self.advisory_db = database;
        self
    }

    /// Replaces [`TIME_BUDGET`].
    pub fn with_time_budget(mut self, budget: Duration) -> RsAnalyzer {
        self.budget = Some(budget);
        self
    }

    fn run(&self, request: &Request, time_limit: Duration) -> Option<Response> {
        match &self.worker {
            Some(executable) => crate::worker::request(executable, request, time_limit),
            None => catch_unwind(AssertUnwindSafe(|| perform(request))).ok(),
        }
    }

    /// The files together; when that fails, each half on its own, down to
    /// the single files that end their run. Nothing starts after the
    /// deadline, and no run goes past it.
    fn batches(&self, base: &Request, files: &[PathBuf], deadline: Instant, out: &mut Response) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            out.unread.extend(files.iter().cloned());
            return;
        }
        let request = Request { files: files.to_vec(), ..base.clone() };
        match self.run(&request, left.min(TIME_LIMIT)) {
            Some(mut response) => {
                out.hits.append(&mut response.hits);
                out.unread.append(&mut response.unread);
                out.capped.append(&mut response.capped);
                out.test_modules.append(&mut response.test_modules);
            }
            None if files.len() <= 1 => out.unread.extend(files.iter().cloned()),
            None => {
                let (left, right) = files.split_at(files.len() / 2);
                self.batches(base, left, deadline, out);
                self.batches(base, right, deadline, out);
            }
        }
    }
}

/// `"3 Rust file(s) <what>: a, b, c"`, with at most five names.
fn listed(files: &[PathBuf], what: &str) -> String {
    let names: Vec<String> = files.iter().take(5).map(|f| f.display().to_string()).collect();
    let more = match files.len() {
        n if n > 5 => format!(", and {} more", n - 5),
        _ => String::new(),
    };
    format!("{} Rust file(s) {what}: {}{more}", files.len(), names.join(", "))
}

fn detector_of(slug: &str) -> Option<&'static crate::detectors::Detector> {
    detector(slug.strip_prefix(PREFIX)?)
}

impl ProjectAnalyzer for RsAnalyzer {
    fn id(&self) -> &'static str {
        "rs"
    }

    fn requires(&self) -> &MatcherGate {
        &GATE
    }

    fn analyze(&self, root: &Path, files: &[PathBuf]) -> Vec<(PathBuf, CandidateMatch)> {
        let root = root.canonicalize().unwrap_or_else(|_| root.to_owned());
        let files: Vec<PathBuf> = files.iter().filter(|f| wanted(f)).cloned().collect();
        let mut notes = Vec::new();
        let mut response = Response::default();
        if !files.is_empty() {
            let base = Request {
                root: root.clone(),
                files: Vec::new(),
                advisory_db: self.advisory_db.clone(),
            };
            let deadline = Instant::now() + self.budget.unwrap_or(TIME_BUDGET);
            self.batches(&base, &files, deadline, &mut response);
        }
        // A module declared behind `#[cfg(test)]` is not compiled, in
        // whichever file it lives.
        let modules = std::mem::take(&mut response.test_modules);
        response.hits.retain(|(rel, hit)| {
            hit.detector == AVOID_UNSAFE_BLOCK
                || !modules.iter().any(|m| rel.with_extension("") == *m || rel.starts_with(m))
        });
        response.unread.sort();
        if !response.unread.is_empty() {
            notes.push(listed(
                &response.unread,
                "could not be read or parsed, or took too long, and were not analysed",
            ));
        }
        response.capped.sort();
        if !response.capped.is_empty() {
            notes.push(listed(
                &response.capped,
                &format!("had more than {MAX_HITS} hits of one detector; the rest were left out"),
            ));
        }
        if self.advisory_db.is_none() && files.iter().any(|f| f.ends_with("Cargo.lock")) {
            notes.push(format!(
                "dependencies were not checked for known vulnerabilities: no advisory database \
                 ({ADVISORY_DB_ENV} is not set)"
            ));
        }
        *self.notes.lock().unwrap_or_else(|e| e.into_inner()) = notes;

        // Hits arrive file by file, so one file's text is held at a time.
        let mut source: Option<(PathBuf, Option<String>)> = None;
        let mut out = Vec::new();
        for (rel, hit) in response.hits {
            if source.as_ref().is_none_or(|(held, _)| *held != rel) {
                let text = read_inside(&root, &root.join(&rel), MAX_SOURCE_BYTES)
                    .ok()
                    .map(|bytes| String::from_utf8_lossy(&bytes).replace("\r\n", "\n"));
                source = Some((rel.clone(), text));
            }
            let text = source.as_ref().and_then(|(_, text)| text.as_deref());
            let snippet = text.map(|t| snippet(t, hit.line)).unwrap_or_default();
            // A hit on a whole block is anchored to its first lines.
            let lines: Vec<u32> = (hit.line..=hit.end_line).take(20).collect();
            let slug = format!("{PREFIX}{}", hit.detector);
            out.push((rel, CandidateMatch::new(&slug, &lines, snippet, &hit.message)));
        }
        out
    }

    fn noise_tier(&self, slug: &str) -> Option<NoiseTier> {
        Some(match detector_of(slug)?.severity {
            Severity::Critical => NoiseTier::Precise,
            Severity::Medium => NoiseTier::Normal,
            Severity::Enhancement => NoiseTier::Noisy,
        })
    }

    fn notes(&self) -> Vec<String> {
        self.notes.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// The line (1-based) with two lines either side, as the matchers cut it.
fn snippet(text: &str, line: u32) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let i = (line as usize).saturating_sub(1).min(lines.len().saturating_sub(1));
    lines[i.saturating_sub(2)..(i + 3).min(lines.len())].join("\n")
}
