// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Project analyzers in a scan (spec 5.10): gated by tech, named by ID,
//! their candidates merged into the same records as the matchers'.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use isonomic_audit_core::paths::DataRoot;
use isonomic_audit_core::registry::{MatcherGate, ProjectAnalyzer};
use isonomic_audit_core::{CandidateMatch, Store};
use isonomic_audit_scanner::matchers;
use isonomic_audit_scanner::scan::{ScanFilesParams, ScanParams, scan, scan_files};

static GATE: MatcherGate =
    MatcherGate { tech: &["solidity"], sentinel_files: &[], sentinel_contains: None };

/// Flags line 1 of every `.sol` file it is given, and one file nobody
/// listed.
struct Fake;

impl ProjectAnalyzer for Fake {
    fn id(&self) -> &'static str {
        "fake"
    }
    fn requires(&self) -> &MatcherGate {
        &GATE
    }
    fn analyze(&self, _root: &Path, files: &[PathBuf]) -> Vec<(PathBuf, CandidateMatch)> {
        let hit = || CandidateMatch::new("fake-first-line", &[1], "line".into(), "first line");
        let mut out: Vec<(PathBuf, CandidateMatch)> = files
            .iter()
            .filter(|f| f.extension().is_some_and(|e| e == "sol"))
            .map(|f| (f.clone(), hit()))
            .collect();
        out.push((PathBuf::from("never/listed.sol"), hit()));
        out
    }
    fn notes(&self) -> Vec<String> {
        vec!["a note".to_owned()]
    }
}

struct Project {
    root: tempfile::TempDir,
    _data: tempfile::TempDir,
    store: Store,
}

fn project(files: &[(&str, &str)]) -> Project {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    for (rel, content) in files {
        let path = root.path().join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    Project { store: Store::new(DataRoot::new(data.path())), root, _data: data }
}

fn full(p: &Project, slugs: Option<&[String]>) -> isonomic_audit_scanner::scan::ScanOutcome {
    let analyzers: Vec<Arc<dyn ProjectAnalyzer>> = vec![Arc::new(Fake)];
    scan(
        &p.store,
        ScanParams {
            project_id: "p",
            root: p.root.path(),
            matchers: &matchers::r1::all(),
            analyzers: &analyzers,
            matcher_slugs: slugs,
            ignore_paths: None,
        },
        &mut |_| {},
    )
    .unwrap()
}

fn slugs_of(p: &Project, rel: &str) -> Vec<String> {
    p.store
        .read_file_record("p", rel)
        .unwrap()
        .map(|r| r.candidates.into_iter().map(|c| c.vuln_slug).collect())
        .unwrap_or_default()
}

const SQL: &str = "const q = \"SELECT * FROM users WHERE id = \" + req.query.id;\ndb.query(q);\n";

#[test]
fn an_analyzer_runs_when_its_tech_is_detected() {
    let p = project(&[("src/A.sol", "contract A {}\n"), ("src/a.ts", SQL)]);
    let out = full(&p, None);
    assert!(out.detected.has("solidity"));
    assert!(out.active_matchers.contains(&"fake".to_owned()));
    assert_eq!(out.analyzer_notes, ["a note"]);
    let run = p.store.read_run_meta("p", &out.run_id).unwrap();
    assert_eq!(run.stats.extra["analyzerNotes"], serde_json::json!(["a note"]));
    assert!(run.scanner_config.unwrap().matcher_slugs.contains(&"fake".to_owned()));
    assert_eq!(slugs_of(&p, "src/A.sol"), ["fake-first-line"]);
    assert!(!slugs_of(&p, "src/a.ts").contains(&"fake-first-line".to_owned()));
    // A path the analyzer made up gets no record.
    assert!(p.store.read_file_record("p", "never/listed.sol").unwrap().is_none());
    let record = p.store.read_file_record("p", "src/A.sol").unwrap().unwrap();
    assert_eq!(record.last_scanned_run_id, out.run_id);
    assert_eq!(record.file_hash.len(), 64);
    // A second scan does not add the same candidate twice.
    full(&p, None);
    assert_eq!(slugs_of(&p, "src/A.sol"), ["fake-first-line"]);
}

#[test]
fn an_analyzer_is_dormant_without_its_tech() {
    let p = project(&[("src/a.ts", SQL)]);
    let out = full(&p, None);
    assert!(!out.detected.has("solidity"));
    assert!(!out.active_matchers.contains(&"fake".to_owned()));
    assert!(out.analyzer_notes.is_empty());
}

#[test]
fn naming_an_analyzer_runs_it_alone() {
    let p = project(&[("src/A.sol", "contract A {}\n"), ("src/a.ts", SQL)]);
    let out = full(&p, Some(&["fake".to_owned()]));
    assert_eq!(out.active_matchers, ["fake"]);
    assert_eq!(slugs_of(&p, "src/A.sol"), ["fake-first-line"]);
    assert!(slugs_of(&p, "src/a.ts").is_empty());
    // Naming matchers only leaves the analyzer out.
    let p = project(&[("src/A.sol", "contract A {}\n")]);
    let out = full(&p, Some(&["xss".to_owned()]));
    assert_eq!(out.active_matchers, ["xss"]);
    assert!(slugs_of(&p, "src/A.sol").is_empty());
}

#[test]
fn a_file_list_scan_runs_analyzers_on_the_listed_files() {
    let p = project(&[
        ("src/A.sol", "contract A {}\n"),
        ("src/B.sol", "contract B {}\n"),
        ("src/a.ts", SQL),
    ]);
    let analyzers: Vec<Arc<dyn ProjectAnalyzer>> = vec![Arc::new(Fake)];
    let listed: Vec<String> =
        ["src/A.sol", "src/a.ts", "src/gone.sol", "../outside.sol"].map(str::to_owned).to_vec();
    let out = scan_files(
        &p.store,
        ScanFilesParams {
            project_id: "p",
            root: p.root.path(),
            matchers: &matchers::r1::all(),
            file_paths: &listed,
            analyzers: &analyzers,
            matcher_slugs: None,
            source: None,
        },
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(out.analyzer_notes, ["a note"]);
    let hits: Vec<(&str, &str)> =
        out.analyzer_hits.iter().map(|(p, c)| (p.as_str(), c.vuln_slug.as_str())).collect();
    assert_eq!(hits, [("src/A.sol", "fake-first-line")]);
    assert_eq!(slugs_of(&p, "src/A.sol"), ["fake-first-line"]);
    assert!(p.store.read_file_record("p", "src/B.sol").unwrap().is_none());
    assert!(p.store.read_file_record("p", "src/gone.sol").unwrap().is_none());
}

/// An analyzer whose work could not be started.
struct Broken;

impl ProjectAnalyzer for Broken {
    fn id(&self) -> &'static str {
        "broken"
    }
    fn requires(&self) -> &MatcherGate {
        &GATE
    }
    fn analyze(&self, _root: &Path, _files: &[PathBuf]) -> Vec<(PathBuf, CandidateMatch)> {
        Vec::new()
    }
    fn notes(&self) -> Vec<String> {
        vec!["a note".to_owned()]
    }
    fn error(&self) -> Option<String> {
        Some("no worker".to_owned())
    }
}

#[test]
fn an_analyzer_that_cannot_work_fails_the_scan() {
    let p = project(&[("src/A.sol", "contract A {}\n")]);
    let analyzers: Vec<Arc<dyn ProjectAnalyzer>> = vec![Arc::new(Broken)];
    let listed = vec!["src/A.sol".to_owned()];
    let error = scan_files(
        &p.store,
        ScanFilesParams {
            project_id: "p",
            root: p.root.path(),
            matchers: &matchers::r1::all(),
            file_paths: &listed,
            analyzers: &analyzers,
            matcher_slugs: None,
            source: None,
        },
        &mut |_| {},
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "analyzer broken: no worker");
    let params = ScanParams {
        project_id: "p",
        root: p.root.path(),
        matchers: &matchers::r1::all(),
        analyzers: &analyzers,
        matcher_slugs: None,
        ignore_paths: None,
    };
    assert_eq!(scan(&p.store, params, &mut |_| {}).unwrap_err().to_string(), error.to_string());
    let runs = p.store.list_runs("p").unwrap();
    assert_eq!(runs.len(), 2);
    for run in runs {
        assert_eq!(run.phase, isonomic_audit_core::types::RunPhase::Error);
        assert_eq!(
            run.stats.extra["analyzerErrors"],
            serde_json::json!(["analyzer broken: no worker"])
        );
        assert_eq!(run.stats.extra["analyzerNotes"], serde_json::json!(["a note"]));
    }
}
