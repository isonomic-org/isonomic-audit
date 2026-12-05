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

use crate::detectors::{Hit, Severity, detector};
use crate::worker::{Answer, BATCH, MAX_SOURCE_BYTES, Memo, Request, TIME_LIMIT, answer, wanted};

/// The prefix of every slug the analyzer produces.
pub const PREFIX: &str = "rs-";

/// Names a checkout of the advisory database for the
/// known-vulnerabilities detector. The operator's, never the scanned
/// repository's; without it that detector does not run.
pub const ADVISORY_DB_ENV: &str = "ISONOMIC_AUDIT_ADVISORY_DB";

/// The longest the analyzer works on one project. Files it has not
/// reached by then are left out and named in the notes.
pub const TIME_BUDGET: Duration = Duration::from_secs(600);

/// The most candidates the analyzer hands the scan for one project.
pub const MAX_CANDIDATES: usize = 20_000;

static GATE: MatcherGate =
    MatcherGate { tech: &["rust-chain"], sentinel_files: &[], sentinel_contains: None };

#[derive(Default)]
pub struct RsAnalyzer {
    /// The executable that serves a batch in a process of its own.
    worker: Option<PathBuf>,
    advisory_db: Option<PathBuf>,
    /// The advisory database's files, read and checked already; in place
    /// of `advisory_db`.
    advisory_files: Option<Vec<String>>,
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

    /// Reads the advisory database from these files, each the text of one
    /// advisory file that was read and checked already (a release's
    /// snapshot), and not from any directory.
    pub fn with_advisory_files(mut self, files: Vec<String>) -> RsAnalyzer {
        self.advisory_files = Some(files);
        self.advisory_db = None;
        self
    }

    /// Replaces [`TIME_BUDGET`].
    pub fn with_time_budget(mut self, budget: Duration) -> RsAnalyzer {
        self.budget = Some(budget);
        self
    }

    /// The answers for the first files of the request: all of them,
    /// unless one ended the run or the time ran out. `None` when the run
    /// could not be started.
    fn answers(
        &self,
        request: &Request,
        time_limit: Duration,
        memo: &mut Memo,
    ) -> Option<Vec<Answer>> {
        match &self.worker {
            Some(executable) => crate::worker::request(executable, request, time_limit),
            None => Some(
                request
                    .files
                    .iter()
                    .map_while(|rel| {
                        catch_unwind(AssertUnwindSafe(|| answer(request, rel, memo))).ok()
                    })
                    .collect(),
            ),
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
        // A path that is not text cannot be handed to the worker.
        let (files, unnamed): (Vec<PathBuf>, Vec<PathBuf>) =
            files.iter().filter(|f| wanted(f)).cloned().partition(|f| f.to_str().is_some());
        let mut notes = Vec::new();
        let base = Request {
            root: root.clone(),
            files: Vec::new(),
            advisory_db: self.advisory_db.clone(),
            advisory_files: None,
        };
        let deadline = Instant::now() + self.budget.unwrap_or(TIME_BUDGET);
        // In this process a file that panics is caught one at a time.
        let size = if self.worker.is_some() { BATCH } else { 1 };
        let (mut unread, mut capped, mut left_out) = (unnamed, Vec::new(), 0);
        let mut memo = Memo::default();
        let mut out = Vec::new();
        let mut next = 0;
        let mut stopped = None;
        'runs: while next < files.len() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                stopped = Some("were not reached in the time allowed and were not analysed");
                break;
            }
            let batch = &files[next..files.len().min(next + size)];
            // The checked files go only to a batch that reads them.
            let locks = batch.iter().any(|f| f.ends_with("Cargo.lock"));
            let advisory_files = self.advisory_files.clone().filter(|_| locks);
            let request = Request { files: batch.to_vec(), advisory_files, ..base.clone() };
            let Some(answers) = self.answers(&request, left.min(TIME_LIMIT), &mut memo) else {
                stopped = Some("were not analysed: the analysis could not be started");
                break;
            };
            let answered = answers.len();
            for (rel, answer) in batch.iter().zip(answers) {
                if out.len() >= MAX_CANDIDATES {
                    stopped =
                        Some("were not analysed: the project already has too many candidates");
                    break 'runs;
                }
                if answer.unread {
                    unread.push(rel.clone());
                }
                left_out += usize::from(answer.left_out);
                let fitted = candidates(&root, rel, answer.hits, &mut out);
                if answer.capped || !fitted {
                    capped.push(rel.clone());
                }
                next += 1;
            }
            // A run that ended early is taken up again from the file it
            // was on. The file that gets nowhere a second time, at the
            // head of its own run, is the one that ends runs.
            if answered == 0 {
                unread.push(files[next].clone());
                next += 1;
            }
        }
        unread.sort();
        if !unread.is_empty() {
            notes.push(listed(
                &unread,
                "could not be read or parsed, or took too long, and were not analysed",
            ));
        }
        if let Some(why) = stopped {
            notes.push(listed(&files[next..], why));
        }
        if left_out > 0 {
            notes.push(format!(
                "{left_out} Rust file(s) are tests, benches or examples of a package and were \
                 not analysed"
            ));
        }
        if !capped.is_empty() {
            notes.push(listed(&capped, "had more hits than are reported; the rest were left out"));
        }
        if self.advisory_db.is_none()
            && self.advisory_files.is_none()
            && files.iter().any(|f| f.ends_with("Cargo.lock"))
        {
            notes.push(format!(
                "dependencies were not checked for known vulnerabilities: no advisory database \
                 ({ADVISORY_DB_ENV} is not set)"
            ));
        }
        *self.notes.lock().unwrap_or_else(|e| e.into_inner()) = notes;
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

/// The most of one line a snippet shows.
const MAX_LINE_BYTES: usize = 400;

/// One file's hits as candidates, up to [`MAX_CANDIDATES`] in `out`;
/// whether all of them fitted. The file is read once, and its lines found
/// once, however many hits it has.
fn candidates(
    root: &Path,
    rel: &Path,
    hits: Vec<Hit>,
    out: &mut Vec<(PathBuf, CandidateMatch)>,
) -> bool {
    if hits.is_empty() {
        return true;
    }
    let text = read_inside(root, &root.join(rel), MAX_SOURCE_BYTES)
        .map(|bytes| String::from_utf8_lossy(&bytes).replace("\r\n", "\n"))
        .unwrap_or_default();
    let lines: Vec<&str> = text.split('\n').collect();
    let room = MAX_CANDIDATES.saturating_sub(out.len());
    let fitted = hits.len() <= room;
    for hit in hits.into_iter().take(room) {
        // The line with two lines either side, as the matchers cut it,
        // each line no longer than a reader would follow.
        let at = (hit.line as usize).saturating_sub(1).min(lines.len() - 1);
        let shown: Vec<&str> = lines[at.saturating_sub(2)..lines.len().min(at + 3)]
            .iter()
            .map(|line| {
                let mut end = line.len().min(MAX_LINE_BYTES);
                while !line.is_char_boundary(end) {
                    end -= 1;
                }
                &line[..end]
            })
            .collect();
        // A hit on a whole block is anchored to its first lines.
        let numbers: Vec<u32> = (hit.line..=hit.end_line).take(20).collect();
        let slug = format!("{PREFIX}{}", hit.detector);
        out.push((
            rel.to_owned(),
            CandidateMatch::new(&slug, &numbers, shown.join("\n"), &hit.message),
        ));
    }
    fitted
}
