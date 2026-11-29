// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The scan: port of R1's `RegexScannerDriver`, `scan` and `scanFiles`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::Arc;

use isonomic_audit_core::config::ProjectLocalConfig;
use isonomic_audit_core::registry::{Matcher, ProjectAnalyzer};
use isonomic_audit_core::run::{NewRun, create_run_meta};
use isonomic_audit_core::types::{
    CandidateMatch, FileRecord, RunPhase, RunStats, RunType, ScanMode, ScannerConfig,
};
use isonomic_audit_core::{Num, Store, StoreError};
use sha2::{Digest, Sha256};

use crate::gate::evaluate_gate;
use crate::glob::{Glob, GlobError};
use crate::tech::{DetectedTech, detect_tech, read_tech_json, write_tech_json};
use crate::walk::{IGNORE_DIRS, IgnoreSet, filter_files, walk_files};

mod analyze;
mod data_globs;
mod lang;

use analyze::{Analysis, check, record_notes, run_analyzers, select_analyzers};
pub use data_globs::data_ignore_globs;
pub use lang::LanguageStats;
use lang::language_stats;

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("No matchers selected")]
    NoMatchers,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Glob(#[from] GlobError),
    #[error(transparent)]
    RunId(#[from] isonomic_audit_core::run::InvalidRunId),
    #[error("{0}")]
    Analyzer(String),
}

/// Progress events, as R1's `ScanProgress`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanProgress {
    /// `index` and `total` (1-based) are set for matchers, not for globs.
    MatcherStarted {
        slug: String,
        message: String,
        index: Option<usize>,
        total: Option<usize>,
    },
    MatcherDone {
        slug: String,
        matches: usize,
        message: String,
        index: Option<usize>,
        total: Option<usize>,
    },
    FileScanned {
        file_path: String,
        matches: usize,
        message: String,
    },
}

/// Matchers merged as R1's registry does: a later matcher with the same
/// slug replaces the earlier one in its original position.
pub fn merge_matchers(lists: &[&[Arc<dyn Matcher>]]) -> Vec<Arc<dyn Matcher>> {
    let mut out: Vec<Arc<dyn Matcher>> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for list in lists {
        for m in *list {
            match index.get(m.slug()) {
                Some(&i) => out[i] = m.clone(),
                None => {
                    index.insert(m.slug().to_owned(), out.len());
                    out.push(m.clone());
                }
            }
        }
    }
    out
}

/// R1's `getBySlugs`: in the order asked, unknown slugs dropped.
pub fn by_slugs(all: &[Arc<dyn Matcher>], slugs: &[String]) -> Vec<Arc<dyn Matcher>> {
    slugs.iter().filter_map(|s| all.iter().find(|m| m.slug() == s).cloned()).collect()
}

/// A file's text as the scanner sees it: lossy UTF-8 with CRLF as LF.
pub fn read_source(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).replace("\r\n", "\n"))
}

fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Adds `found` to `record` unless an identical candidate is there.
pub fn merge_candidates(record: &mut FileRecord, found: Vec<CandidateMatch>) {
    for m in found {
        let dup = record.candidates.iter().any(|c| {
            c.vuln_slug == m.vuln_slug
                && c.matched_pattern == m.matched_pattern
                && c.line_numbers == m.line_numbers
        });
        if !dup {
            record.candidates.push(m);
        }
    }
}

pub struct ScanParams<'a> {
    pub project_id: &'a str,
    pub root: &'a Path,
    /// The registry: built-ins merged with project matchers.
    pub matchers: &'a [Arc<dyn Matcher>],
    /// Whole-project analyzers (spec 5.10); a slug names one by its ID.
    pub analyzers: &'a [Arc<dyn ProjectAnalyzer>],
    /// `--matchers`: run exactly these, gates notwithstanding.
    pub matcher_slugs: Option<&'a [String]>,
    /// Extra ignore globs; `None` reads `data/<id>/config.json`.
    pub ignore_paths: Option<Vec<String>>,
}

#[derive(Debug)]
pub struct ScanOutcome {
    pub run_id: String,
    /// Files with candidates (R1 names this `candidateCount`).
    pub candidate_count: usize,
    pub detected: DetectedTech,
    pub active_matchers: Vec<String>,
    pub skipped_matchers: Vec<String>,
    pub language_stats: Vec<LanguageStats>,
    /// What the analyzers skipped and why.
    pub analyzer_notes: Vec<String>,
}

fn gate_matchers(
    selected: Vec<Arc<dyn Matcher>>,
    honor_all: bool,
    detected: &DetectedTech,
    root: &Path,
) -> (Vec<Arc<dyn Matcher>>, Vec<String>) {
    let mut active = Vec::new();
    let mut skipped = Vec::new();
    for m in selected {
        if honor_all || evaluate_gate(m.requires(), detected, root) {
            active.push(m);
        } else {
            skipped.push(m.slug().to_owned());
        }
    }
    (active, skipped)
}

fn select(
    all: &[Arc<dyn Matcher>],
    analyzers: &[Arc<dyn ProjectAnalyzer>],
    slugs: Option<&[String]>,
) -> Result<Vec<Arc<dyn Matcher>>, ScanError> {
    let selected = match slugs {
        Some(s) => by_slugs(all, s),
        None => all.to_vec(),
    };
    let named = slugs.is_some_and(|s| analyzers.iter().any(|a| s.iter().any(|x| x == a.id())));
    if selected.is_empty() && !named { Err(ScanError::NoMatchers) } else { Ok(selected) }
}

/// The run's slugs: matchers, then analyzers by ID.
fn run_slugs(matchers: &[Arc<dyn Matcher>], analyzers: &[Arc<dyn ProjectAnalyzer>]) -> Vec<String> {
    matchers
        .iter()
        .map(|m| m.slug().to_owned())
        .chain(analyzers.iter().map(|a| a.id().to_owned()))
        .collect()
}

/// A full scan: detect tech, gate matchers, walk the tree, merge
/// candidates into records and record the run.
pub fn scan(
    store: &Store,
    params: ScanParams<'_>,
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<ScanOutcome, ScanError> {
    let selected = select(params.matchers, params.analyzers, params.matcher_slugs)?;
    store.ensure_project(params.project_id, params.root)?;
    let abs_root = std::path::absolute(params.root)?;
    let detected = detect_tech(&abs_root, &store.now_iso());
    write_tech_json(store.root(), params.project_id, &detected)?;
    let (matchers, skipped) =
        gate_matchers(selected, params.matcher_slugs.is_some(), &detected, &abs_root);
    let analyzers = select_analyzers(params.analyzers, params.matcher_slugs, &detected, &abs_root);

    let meta = create_run_meta(
        store.clock(),
        NewRun {
            project_id: params.project_id,
            root_path: params.root,
            kind: RunType::Scan,
            scanner_config: Some(ScannerConfig {
                matcher_slugs: run_slugs(&matchers, &analyzers),
                ..Default::default()
            }),
            processor_config: None,
            run_id: None,
        },
    )?;
    store.write_run_meta(&meta)?;

    let ignore_paths = match params.ignore_paths {
        Some(p) => p,
        None => ProjectLocalConfig::read(
            &store.root().data_dir(params.project_id).map_err(StoreError::from)?,
        )
        .ignore_paths
        .unwrap_or_default(),
    };
    let data_globs = data_ignore_globs(&abs_root, store.root().path());
    let ignore: Vec<String> = IGNORE_DIRS
        .iter()
        .map(|s| (*s).to_owned())
        .chain(data_globs.iter().cloned())
        .chain(ignore_paths.iter().cloned())
        .collect();
    let (records, analyzer_notes) = run_driver(
        store,
        &abs_root,
        (&matchers, &analyzers),
        params.project_id,
        &meta.run_id,
        &ignore,
        progress,
    )?;

    let language_stats = language_stats(&abs_root, &records, &data_globs, &ignore_paths)?;
    let candidates: usize = records.iter().map(|r| r.candidates.len()).sum();
    let mut stats = RunStats {
        files_scanned: Some(Num::from(records.len())),
        candidates_found: Some(Num::from(candidates)),
        ..Default::default()
    };
    record_notes(&mut stats, &analyzer_notes);
    store.complete_run(params.project_id, &meta.run_id, RunPhase::Done, Some(&stats))?;
    Ok(ScanOutcome {
        run_id: meta.run_id,
        candidate_count: records.len(),
        detected,
        active_matchers: run_slugs(&matchers, &analyzers),
        skipped_matchers: skipped,
        language_stats,
        analyzer_notes,
    })
}

/// The matchers and the analyzers of a run.
type Passes<'a> = (&'a [Arc<dyn Matcher>], &'a [Arc<dyn ProjectAnalyzer>]);

/// R1's `RegexScannerDriver.scan`.
fn run_driver(
    store: &Store,
    root: &Path,
    (matchers, analyzers): Passes<'_>,
    project_id: &str,
    run_id: &str,
    ignore: &[String],
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<(Vec<FileRecord>, Vec<String>), ScanError> {
    let ignore = IgnoreSet::new(ignore)?;
    let universe = walk_files(root, &ignore);
    // One file list per distinct sorted pattern set, as R1 globs per group.
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let key_of = |m: &dyn Matcher| {
        let mut p: Vec<&str> = m.file_patterns().to_vec();
        p.sort_unstable();
        p.join("|")
    };
    // R1 sorts each matcher's patterns in place while keying, so the
    // message shows the first matcher's patterns sorted.
    let mut order: Vec<(String, Vec<&str>)> = Vec::new();
    for m in matchers {
        let key = key_of(m.as_ref());
        if !order.iter().any(|(k, _)| *k == key) {
            let mut p: Vec<&str> = m.file_patterns().to_vec();
            p.sort_unstable();
            order.push((key, p));
        }
    }
    let unique = order.len();
    for (done, (key, patterns)) in order.into_iter().enumerate() {
        let more = if patterns.len() > 3 { "..." } else { "" };
        let shown = patterns.iter().take(3).copied().collect::<Vec<_>>().join(", ");
        progress(ScanProgress::MatcherStarted {
            slug: "glob".into(),
            message: format!("Globbing pattern {}/{unique}: {shown}{more}", done + 1),
            index: None,
            total: None,
        });
        let globs: Vec<Glob> = patterns.iter().filter_map(|p| Glob::new(p, false).ok()).collect();
        let files = filter_files(&universe, &globs);
        progress(ScanProgress::MatcherDone {
            slug: "glob".into(),
            matches: files.len(),
            message: format!("Found {} files", files.len()),
            index: None,
            total: None,
        });
        groups.insert(key, files);
    }

    let mut contents: HashMap<String, Option<String>> = HashMap::new();
    let mut upserted: BTreeMap<String, FileRecord> = BTreeMap::new();
    let total = matchers.len();
    for (mi, m) in matchers.iter().enumerate() {
        progress(ScanProgress::MatcherStarted {
            slug: m.slug().to_owned(),
            message: format!("Running matcher: {}", m.slug()),
            index: Some(mi + 1),
            total: Some(total),
        });
        let mut count = 0;
        for rel in &groups[&key_of(m.as_ref())] {
            let content =
                contents.entry(rel.clone()).or_insert_with(|| read_source(&root.join(rel)));
            let Some(content) = content.as_deref().filter(|c| !c.is_empty()) else { continue };
            let found = m.matches(content, rel);
            if found.is_empty() {
                continue;
            }
            let n = found.len();
            count += n;
            let record = match upserted.entry(rel.clone()) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => e.insert(
                    store
                        .read_file_record(project_id, rel)?
                        .unwrap_or_else(|| FileRecord::new(project_id, rel)),
                ),
            };
            merge_candidates(record, found);
            record.last_scanned_at = store.now_iso();
            record.last_scanned_run_id = run_id.to_owned();
            record.file_hash = sha256_hex(content);
            progress(ScanProgress::FileScanned {
                file_path: rel.clone(),
                matches: n,
                message: format!("Found {n} match(es) in {rel}"),
            });
        }
        progress(ScanProgress::MatcherDone {
            slug: m.slug().to_owned(),
            matches: count,
            message: format!("Matcher {}: {count} match(es)", m.slug()),
            index: Some(mi + 1),
            total: Some(total),
        });
    }
    // Isonomic addition (spec 5.10): the analyzers see the whole file list.
    let analysis = run_analyzers(analyzers, root, &universe, progress);
    check(store, project_id, run_id, &analysis)?;
    let Analysis { candidates, notes, .. } = analysis;
    for (rel, found) in candidates {
        let Some(content) = read_source(&root.join(&rel)).filter(|c| !c.is_empty()) else {
            continue;
        };
        let n = found.len();
        let record = match upserted.entry(rel.clone()) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => e.insert(
                store
                    .read_file_record(project_id, &rel)?
                    .unwrap_or_else(|| FileRecord::new(project_id, &rel)),
            ),
        };
        merge_candidates(record, found);
        record.last_scanned_at = store.now_iso();
        record.last_scanned_run_id = run_id.to_owned();
        record.file_hash = sha256_hex(&content);
        progress(ScanProgress::FileScanned {
            file_path: rel.clone(),
            matches: n,
            message: format!("Found {n} match(es) in {rel}"),
        });
    }
    for record in upserted.values() {
        store.write_file_record(record)?;
    }
    Ok((upserted.into_values().collect(), notes))
}

pub struct ScanFilesParams<'a> {
    pub project_id: &'a str,
    pub root: &'a Path,
    pub matchers: &'a [Arc<dyn Matcher>],
    /// Root-relative POSIX paths; the caller filters ignores.
    pub file_paths: &'a [String],
    pub analyzers: &'a [Arc<dyn ProjectAnalyzer>],
    pub matcher_slugs: Option<&'a [String]>,
    /// Origin label for the run (for example `git-diff:origin/main`).
    pub source: Option<String>,
}

#[derive(Debug)]
pub struct ScanFilesOutcome {
    pub run_id: String,
    pub files_scanned: usize,
    pub candidate_count: usize,
    pub detected: DetectedTech,
    pub active_matchers: Vec<String>,
    pub skipped_matchers: Vec<String>,
    pub analyzer_notes: Vec<String>,
    /// What the analyzers found in this run, by path.
    pub analyzer_hits: Vec<(String, CandidateMatch)>,
}

/// R1's `scanFiles`: scan a given list and write a record for every
/// listed file that exists, hit or not.
pub fn scan_files(
    store: &Store,
    params: ScanFilesParams<'_>,
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<ScanFilesOutcome, ScanError> {
    let selected = select(params.matchers, params.analyzers, params.matcher_slugs)?;
    store.ensure_project(params.project_id, params.root)?;
    let abs_root = std::path::absolute(params.root)?;
    let detected = match read_tech_json(store.root(), params.project_id) {
        Some(d) => d,
        None => {
            let d = detect_tech(&abs_root, &store.now_iso());
            write_tech_json(store.root(), params.project_id, &d)?;
            d
        }
    };
    let (matchers, skipped) =
        gate_matchers(selected, params.matcher_slugs.is_some(), &detected, &abs_root);
    let analyzers = select_analyzers(params.analyzers, params.matcher_slugs, &detected, &abs_root);
    let meta = create_run_meta(
        store.clock(),
        NewRun {
            project_id: params.project_id,
            root_path: &abs_root,
            kind: RunType::Scan,
            scanner_config: Some(ScannerConfig {
                matcher_slugs: run_slugs(&matchers, &analyzers),
                mode: Some(ScanMode::Files),
                source: params.source.clone(),
                file_count: Some(Num::from(params.file_paths.len())),
                ..Default::default()
            }),
            processor_config: None,
            run_id: None,
        },
    )?;
    store.write_run_meta(&meta)?;

    let mut paths: Vec<String> = Vec::new();
    for p in params.file_paths {
        let p = p.replace('\\', "/");
        if !paths.contains(&p) {
            paths.push(p);
        }
    }
    let filters: Vec<(Arc<dyn Matcher>, Vec<Glob>)> = matchers
        .iter()
        .map(|m| {
            (m.clone(), m.file_patterns().iter().filter_map(|p| Glob::new(p, true).ok()).collect())
        })
        .collect();

    // Isonomic addition (spec 5.10): the analyzers see the listed files
    // that exist inside the root.
    let listed: Vec<String> = paths
        .iter()
        .filter(|rel| {
            isonomic_audit_core::paths::jail(&abs_root, rel).is_ok_and(|abs| abs.is_file())
        })
        .cloned()
        .collect();
    let analysis = run_analyzers(&analyzers, &abs_root, &listed, progress);
    check(store, params.project_id, &meta.run_id, &analysis)?;
    let Analysis { candidates: mut analyzed, notes, .. } = analysis;
    let mut analyzer_hits = Vec::new();

    let mut total = 0;
    for rel in &paths {
        // Isonomic change (spec 7.3): a listed path that leaves the root,
        // directly or through a symlink, is skipped like a missing one.
        let Ok(abs) = isonomic_audit_core::paths::jail(&abs_root, rel) else {
            progress(ScanProgress::FileScanned {
                file_path: rel.clone(),
                matches: 0,
                message: "Skipping a path outside the project root".to_owned(),
            });
            continue;
        };
        if !abs.is_file() {
            progress(ScanProgress::FileScanned {
                file_path: rel.clone(),
                matches: 0,
                message: format!("Skipping missing file: {rel}"),
            });
            continue;
        }
        let content = read_source(&abs).unwrap_or_default();
        let hash = if content.is_empty() { String::new() } else { sha256_hex(&content) };
        let mut record = store
            .read_file_record(params.project_id, rel)?
            .unwrap_or_else(|| FileRecord::new(params.project_id, rel));
        let mut n = 0;
        if !content.is_empty() {
            for (m, globs) in &filters {
                if !globs.iter().any(|g| g.is_match(rel)) {
                    continue;
                }
                let found = m.matches(&content, rel);
                n += found.len();
                merge_candidates(&mut record, found);
            }
            if let Some(found) = analyzed.remove(rel) {
                n += found.len();
                analyzer_hits.extend(found.iter().map(|c| (rel.clone(), c.clone())));
                merge_candidates(&mut record, found);
            }
        }
        record.last_scanned_at = store.now_iso();
        record.last_scanned_run_id = meta.run_id.clone();
        record.file_hash = hash;
        store.write_file_record(&record)?;
        total += n;
        progress(ScanProgress::FileScanned {
            file_path: rel.clone(),
            matches: n,
            message: format!("{rel}: {n} match(es)"),
        });
    }
    let mut stats = RunStats {
        files_scanned: Some(Num::from(paths.len())),
        candidates_found: Some(Num::from(total)),
        ..Default::default()
    };
    record_notes(&mut stats, &notes);
    store.complete_run(params.project_id, &meta.run_id, RunPhase::Done, Some(&stats))?;
    Ok(ScanFilesOutcome {
        run_id: meta.run_id,
        files_scanned: paths.len(),
        candidate_count: total,
        detected,
        active_matchers: run_slugs(&matchers, &analyzers),
        skipped_matchers: skipped,
        analyzer_notes: notes,
        analyzer_hits,
    })
}
