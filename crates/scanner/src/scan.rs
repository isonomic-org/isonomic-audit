// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The scan: port of R1's `RegexScannerDriver`, `scan` and `scanFiles`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::Arc;

use isonomic_audit_core::config::ProjectLocalConfig;
use isonomic_audit_core::registry::Matcher;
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
}

/// Progress events, as R1's `ScanProgress`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanProgress {
    MatcherStarted { slug: String, message: String },
    MatcherDone { slug: String, matches: usize, message: String },
    FileScanned { file_path: String, matches: usize, message: String },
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

/// The glob patterns that keep the tool's own data out of a scan: R1's
/// `deepsecDataIgnoreGlobs`. Only project directories whose `project.json`
/// names them are ignored, under the active data root and under `root/data`.
pub fn data_ignore_globs(root: &Path, data_root: &Path) -> Vec<String> {
    let abs_root = std::path::absolute(root).unwrap_or_else(|_| root.to_owned());
    let mut globs = Vec::new();
    let mut seen = Vec::new();
    for data in [
        std::path::absolute(data_root).unwrap_or_else(|_| data_root.to_owned()),
        abs_root.join("data"),
    ] {
        if seen.contains(&data) {
            continue;
        }
        seen.push(data.clone());
        let Ok(rel) = data.strip_prefix(&abs_root) else { continue };
        let rel = rel.to_string_lossy().replace('\\', "/");
        if rel.is_empty() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&data) else { continue };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            if !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            if !is_project_dir(&e.path(), &name) {
                continue;
            }
            let p = escape_glob(&format!("{rel}/{name}"));
            for tail in ["files/**", "runs/**", "reports/**", "project.json", "tech.json"] {
                globs.push(format!("{p}/{tail}"));
            }
        }
    }
    globs
}

fn is_project_dir(dir: &Path, id: &str) -> bool {
    fs::read_to_string(dir.join("project.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<isonomic_audit_core::types::ProjectConfig>(&t).ok())
        .is_some_and(|c| c.project_id == id)
}

/// minimatch's `escape(s, { magicalBraces: true })`.
fn escape_glob(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '?' | '*' | '(' | ')' | '[' | ']' | '{' | '}') {
            out.push('\\');
        }
        out.push(c);
    }
    out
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

/// Per-language counts, as R1's `LanguageStats`.
#[derive(Clone, Debug, PartialEq)]
pub struct LanguageStats {
    pub language: &'static str,
    pub scanned_files: usize,
    pub candidates: usize,
    pub match_rate: f64,
}

const LANGUAGE_EXTENSIONS: &[(&str, &[&str])] = &[
    ("typescript", &[".ts", ".tsx", ".cts", ".mts"]),
    ("javascript", &[".js", ".jsx", ".cjs", ".mjs"]),
    ("python", &[".py"]),
    ("ruby", &[".rb"]),
    ("php", &[".php"]),
    ("go", &[".go"]),
    ("rust", &[".rs"]),
    ("java", &[".java"]),
    ("kotlin", &[".kt", ".kts"]),
    ("csharp", &[".cs"]),
    ("lua", &[".lua"]),
    ("terraform", &[".tf"]),
];

/// Node's `path.extname(p).toLowerCase()`.
fn extname(p: &str) -> String {
    let base = p.rsplit('/').next().unwrap_or(p);
    match base.rfind('.') {
        Some(i) if i > 0 => base[i..].to_lowercase(),
        _ => String::new(),
    }
}

fn language_of(p: &str) -> Option<&'static str> {
    let ext = extname(p);
    LANGUAGE_EXTENSIONS.iter().find(|(_, exts)| exts.contains(&ext.as_str())).map(|(l, _)| *l)
}

pub struct ScanParams<'a> {
    pub project_id: &'a str,
    pub root: &'a Path,
    /// The registry: built-ins merged with project matchers.
    pub matchers: &'a [Arc<dyn Matcher>],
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
    slugs: Option<&[String]>,
) -> Result<Vec<Arc<dyn Matcher>>, ScanError> {
    let selected = match slugs {
        Some(s) => by_slugs(all, s),
        None => all.to_vec(),
    };
    if selected.is_empty() { Err(ScanError::NoMatchers) } else { Ok(selected) }
}

/// A full scan: detect tech, gate matchers, walk the tree, merge
/// candidates into records and record the run.
pub fn scan(
    store: &Store,
    params: ScanParams<'_>,
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<ScanOutcome, ScanError> {
    let selected = select(params.matchers, params.matcher_slugs)?;
    store.ensure_project(params.project_id, params.root)?;
    let abs_root = std::path::absolute(params.root)?;
    let detected = detect_tech(&abs_root, &store.now_iso());
    write_tech_json(store.root(), params.project_id, &detected)?;
    let (matchers, skipped) =
        gate_matchers(selected, params.matcher_slugs.is_some(), &detected, &abs_root);

    let meta = create_run_meta(
        store.clock(),
        NewRun {
            project_id: params.project_id,
            root_path: params.root,
            kind: RunType::Scan,
            scanner_config: Some(ScannerConfig {
                matcher_slugs: matchers.iter().map(|m| m.slug().to_owned()).collect(),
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
    let records = run_driver(
        store,
        &abs_root,
        &matchers,
        params.project_id,
        &meta.run_id,
        &ignore,
        progress,
    )?;

    let language_stats = language_stats(&abs_root, &records, &data_globs, &ignore_paths)?;
    let candidates: usize = records.iter().map(|r| r.candidates.len()).sum();
    let stats = RunStats {
        files_scanned: Some(Num::from(records.len())),
        candidates_found: Some(Num::from(candidates)),
        ..Default::default()
    };
    store.complete_run(params.project_id, &meta.run_id, RunPhase::Done, Some(&stats))?;
    Ok(ScanOutcome {
        run_id: meta.run_id,
        candidate_count: records.len(),
        detected,
        active_matchers: matchers.iter().map(|m| m.slug().to_owned()).collect(),
        skipped_matchers: skipped,
        language_stats,
    })
}

/// R1's `RegexScannerDriver.scan`.
fn run_driver(
    store: &Store,
    root: &Path,
    matchers: &[Arc<dyn Matcher>],
    project_id: &str,
    run_id: &str,
    ignore: &[String],
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<Vec<FileRecord>, ScanError> {
    let ignore = IgnoreSet::new(ignore)?;
    let universe = walk_files(root, &ignore);
    // One file list per distinct sorted pattern set, as R1 globs per group.
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let key_of = |m: &dyn Matcher| {
        let mut p: Vec<&str> = m.file_patterns().to_vec();
        p.sort_unstable();
        p.join("|")
    };
    for m in matchers {
        let key = key_of(m.as_ref());
        if groups.contains_key(&key) {
            continue;
        }
        progress(ScanProgress::MatcherStarted {
            slug: "glob".into(),
            message: format!("Globbing pattern: {key}"),
        });
        let globs: Vec<Glob> =
            m.file_patterns().iter().filter_map(|p| Glob::new(p, false).ok()).collect();
        let files = filter_files(&universe, &globs);
        progress(ScanProgress::MatcherDone {
            slug: "glob".into(),
            matches: files.len(),
            message: format!("Found {} files", files.len()),
        });
        groups.insert(key, files);
    }

    let mut contents: HashMap<String, Option<String>> = HashMap::new();
    let mut upserted: BTreeMap<String, FileRecord> = BTreeMap::new();
    for m in matchers {
        progress(ScanProgress::MatcherStarted {
            slug: m.slug().to_owned(),
            message: format!("Running matcher: {}", m.slug()),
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
        });
    }
    for record in upserted.values() {
        store.write_file_record(record)?;
    }
    Ok(upserted.into_values().collect())
}

fn language_stats(
    root: &Path,
    records: &[FileRecord],
    data_globs: &[String],
    ignore_paths: &[String],
) -> Result<Vec<LanguageStats>, ScanError> {
    const BASE: &[&str] = &["**/node_modules/**", "**/.git/**", "**/.isonomic-audit/data/**"];
    const REST: &[&str] = &[
        "**/dist/**",
        "**/build/**",
        "**/.next/**",
        "**/coverage/**",
        "**/.turbo/**",
        "**/vendor/**",
        "**/__tests__/**",
        "**/test/**",
        "**/tests/**",
        "**/*.test.*",
        "**/*.spec.*",
        "**/fixtures/**",
    ];
    let ignore: Vec<String> = BASE
        .iter()
        .map(|s| (*s).to_owned())
        .chain(data_globs.iter().cloned())
        .chain(REST.iter().map(|s| (*s).to_owned()))
        .chain(ignore_paths.iter().cloned())
        .collect();
    let files = walk_files(root, &IgnoreSet::new(&ignore)?);
    let mut by_lang: HashMap<&str, usize> = HashMap::new();
    for r in records {
        if let Some(l) = language_of(&r.file_path) {
            *by_lang.entry(l).or_default() += 1;
        }
    }
    let mut out = Vec::new();
    for (lang, exts) in LANGUAGE_EXTENSIONS {
        let globs: Vec<Glob> =
            exts.iter().filter_map(|e| Glob::new(&format!("**/*{e}"), false).ok()).collect();
        let scanned = filter_files(&files, &globs).len();
        if scanned == 0 {
            continue;
        }
        let candidates = by_lang.get(lang).copied().unwrap_or(0);
        out.push(LanguageStats {
            language: lang,
            scanned_files: scanned,
            candidates,
            match_rate: candidates as f64 / scanned as f64,
        });
    }
    Ok(out)
}

pub struct ScanFilesParams<'a> {
    pub project_id: &'a str,
    pub root: &'a Path,
    pub matchers: &'a [Arc<dyn Matcher>],
    /// Root-relative POSIX paths; the caller filters ignores.
    pub file_paths: &'a [String],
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
}

/// R1's `scanFiles`: scan a given list and write a record for every
/// listed file that exists, hit or not.
pub fn scan_files(
    store: &Store,
    params: ScanFilesParams<'_>,
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<ScanFilesOutcome, ScanError> {
    let selected = select(params.matchers, params.matcher_slugs)?;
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
    let meta = create_run_meta(
        store.clock(),
        NewRun {
            project_id: params.project_id,
            root_path: &abs_root,
            kind: RunType::Scan,
            scanner_config: Some(ScannerConfig {
                matcher_slugs: matchers.iter().map(|m| m.slug().to_owned()).collect(),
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

    let mut total = 0;
    for rel in &paths {
        let abs = abs_root.join(rel);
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
    let stats = RunStats {
        files_scanned: Some(Num::from(paths.len())),
        candidates_found: Some(Num::from(total)),
        ..Default::default()
    };
    store.complete_run(params.project_id, &meta.run_id, RunPhase::Done, Some(&stats))?;
    Ok(ScanFilesOutcome {
        run_id: meta.run_id,
        files_scanned: paths.len(),
        candidate_count: total,
        detected,
        active_matchers: matchers.iter().map(|m| m.slug().to_owned()).collect(),
        skipped_matchers: skipped,
    })
}
