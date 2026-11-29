// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Project analyzers in a scan (spec 5.10, Isonomic addition): gated like
//! matchers, run once over the file list, their candidates merged into the
//! same records.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use isonomic_audit_core::CandidateMatch;
use isonomic_audit_core::Store;
use isonomic_audit_core::registry::ProjectAnalyzer;
use isonomic_audit_core::types::{RunPhase, RunStats};

use super::{ScanError, ScanProgress};
use crate::gate::evaluate_gate;
use crate::tech::DetectedTech;

/// The analyzers a scan runs: with `--matchers`, exactly the ones named,
/// gates notwithstanding; otherwise every one whose gate passes.
pub(super) fn select_analyzers(
    all: &[Arc<dyn ProjectAnalyzer>],
    slugs: Option<&[String]>,
    detected: &DetectedTech,
    root: &Path,
) -> Vec<Arc<dyn ProjectAnalyzer>> {
    all.iter()
        .filter(|a| match slugs {
            Some(s) => s.iter().any(|slug| slug == a.id()),
            None => evaluate_gate(Some(a.requires()), detected, root),
        })
        .cloned()
        .collect()
}

/// What the analyzers found, by root-relative path, and their notes.
#[derive(Debug, Default)]
pub(super) struct Analysis {
    pub candidates: BTreeMap<String, Vec<CandidateMatch>>,
    pub notes: Vec<String>,
    /// Why an analyzer could not do its work: these fail the scan.
    pub errors: Vec<String>,
}

/// Runs each analyzer over `files` (root-relative). A path an analyzer
/// returns that is not in `files` is dropped.
pub(super) fn run_analyzers(
    analyzers: &[Arc<dyn ProjectAnalyzer>],
    root: &Path,
    files: &[String],
    progress: &mut dyn FnMut(ScanProgress),
) -> Analysis {
    let mut out = Analysis::default();
    if analyzers.is_empty() || files.is_empty() {
        return out;
    }
    let paths: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
    for a in analyzers {
        progress(ScanProgress::MatcherStarted {
            slug: a.id().to_owned(),
            message: format!("Running analyzer: {}", a.id()),
            index: None,
            total: None,
        });
        let mut count = 0;
        for (path, candidate) in a.analyze(root, &paths) {
            let rel = path.to_string_lossy().replace('\\', "/");
            if files.contains(&rel) {
                count += 1;
                out.candidates.entry(rel).or_default().push(candidate);
            }
        }
        out.notes.extend(a.notes());
        out.errors.extend(a.error().map(|e| format!("analyzer {}: {e}", a.id())));
        progress(ScanProgress::MatcherDone {
            slug: a.id().to_owned(),
            matches: count,
            message: format!("Analyzer {}: {count} match(es)", a.id()),
            index: None,
            total: None,
        });
    }
    out
}

/// Keeps the analyzers' notes with the run (`stats.analyzerNotes`), so
/// what a scan skipped is on record and not only on the terminal.
pub(super) fn record_notes(stats: &mut RunStats, notes: &[String]) {
    if !notes.is_empty() {
        let notes = notes.iter().cloned().map(serde_json::Value::String).collect();
        stats.extra.insert("analyzerNotes".to_owned(), serde_json::Value::Array(notes));
    }
}

/// Fails the run when an analyzer could not do its work: the run is
/// recorded as an error, with the notes and the reasons.
pub(super) fn check(
    store: &Store,
    project_id: &str,
    run_id: &str,
    analysis: &Analysis,
) -> Result<(), ScanError> {
    if analysis.errors.is_empty() {
        return Ok(());
    }
    let mut stats = RunStats::default();
    record_notes(&mut stats, &analysis.notes);
    let errors = analysis.errors.iter().cloned().map(serde_json::Value::String).collect();
    stats.extra.insert("analyzerErrors".to_owned(), serde_json::Value::Array(errors));
    store.complete_run(project_id, run_id, RunPhase::Error, Some(&stats))?;
    Err(ScanError::Analyzer(analysis.errors.join("; ")))
}
