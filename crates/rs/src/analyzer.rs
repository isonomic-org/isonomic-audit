// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Rust project analyzer (spec 5.10): C8's detectors over the Rust
//! sources and Cargo files of a project that touches a chain or holds
//! keys, each hit a candidate for the scanner. Never fails a scan: a file
//! that cannot be read or parsed is left out and named in the notes.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use isonomic_audit_core::CandidateMatch;
use isonomic_audit_core::isolate::read_inside;
use isonomic_audit_core::registry::{MatcherGate, NoiseTier, ProjectAnalyzer};

use crate::detectors::{Severity, detector};
use crate::worker::{MAX_SOURCE_BYTES, Request, Response, perform, wanted};

/// The prefix of every slug the analyzer produces.
pub const PREFIX: &str = "rs-";

/// Names a checkout of the advisory database for the
/// known-vulnerabilities detector. The operator's, never the scanned
/// repository's; without it that detector does not run.
pub const ADVISORY_DB_ENV: &str = "ISONOMIC_AUDIT_ADVISORY_DB";

static GATE: MatcherGate =
    MatcherGate { tech: &["rust-chain"], sentinel_files: &[], sentinel_contains: None };

#[derive(Default)]
pub struct RsAnalyzer {
    /// The executable that serves a batch in a process of its own.
    worker: Option<PathBuf>,
    advisory_db: Option<PathBuf>,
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

    fn run(&self, request: &Request) -> Option<Response> {
        match &self.worker {
            Some(executable) => crate::worker::request(executable, request),
            None => catch_unwind(AssertUnwindSafe(|| perform(request))).ok(),
        }
    }

    /// The files together; when that fails, each half on its own, down to
    /// the single files that end their run.
    fn batches(&self, base: &Request, files: &[PathBuf], out: &mut Response) {
        match self.run(&Request { files: files.to_vec(), ..base.clone() }) {
            Some(mut response) => {
                out.hits.append(&mut response.hits);
                out.unread.append(&mut response.unread);
            }
            None if files.len() <= 1 => out.unread.extend(files.iter().cloned()),
            None => {
                let (left, right) = files.split_at(files.len() / 2);
                self.batches(base, left, out);
                self.batches(base, right, out);
            }
        }
    }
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
            self.batches(&base, &files, &mut response);
        }
        response.unread.sort();
        if !response.unread.is_empty() {
            let names: Vec<String> =
                response.unread.iter().take(5).map(|f| f.display().to_string()).collect();
            let more = match response.unread.len() {
                n if n > 5 => format!(", and {} more", n - 5),
                _ => String::new(),
            };
            notes.push(format!(
                "{} Rust file(s) could not be read or parsed and were not analysed: {}{more}",
                response.unread.len(),
                names.join(", ")
            ));
        }
        if self.advisory_db.is_none() && files.iter().any(|f| f.ends_with("Cargo.lock")) {
            notes.push(format!(
                "dependencies were not checked for known vulnerabilities: no advisory database \
                 ({ADVISORY_DB_ENV} is not set)"
            ));
        }
        *self.notes.lock().unwrap_or_else(|e| e.into_inner()) = notes;

        let mut sources: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();
        let mut out = Vec::new();
        for (rel, hit) in response.hits {
            let text = sources.entry(rel.clone()).or_insert_with(|| {
                let bytes = read_inside(&root, &root.join(&rel), MAX_SOURCE_BYTES).ok()?;
                Some(String::from_utf8_lossy(&bytes).replace("\r\n", "\n"))
            });
            let snippet = text.as_deref().map(|t| snippet(t, hit.line)).unwrap_or_default();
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
