// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The bounds on the lint runs: the time limit of one run, the time budget
//! of a scan, the output cap, and a worker that cannot be started. The
//! worker here is a shell script that answers as told, so each case is
//! quick and does not depend on what C1 makes of a file.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use isonomic_audit_core::registry::ProjectAnalyzer;
use isonomic_audit_sol::analyzer::SolAnalyzer;
use isonomic_audit_sol::worker::Limits;

const NAMES: &[&str] = &["A", "B", "C", "D", "E", "F", "G", "Slow"];

/// A project of eight contracts, and a worker that logs each request on a
/// line of its own and then runs `then`.
fn setup(then: &str) -> (tempfile::TempDir, PathBuf, Vec<PathBuf>) {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("repo");
    std::fs::create_dir_all(root.join("src")).unwrap();
    let files: Vec<PathBuf> = NAMES.iter().map(|n| PathBuf::from(format!("src/{n}.sol"))).collect();
    for (name, rel) in NAMES.iter().zip(&files) {
        std::fs::write(root.join(rel), format!("contract {name} {{}}\n")).unwrap();
    }
    let worker = d.path().join("worker.sh");
    let log = d.path().join("log");
    let script = format!("#!/bin/sh\nreq=$(cat)\necho \"$req\" >> '{}'\n{then}\n", log.display());
    std::fs::write(&worker, script).unwrap();
    std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o755)).unwrap();
    (d, root, files)
}

fn worker(d: &tempfile::TempDir) -> Option<PathBuf> {
    Some(d.path().join("worker.sh"))
}

/// The logged requests, one per run.
fn requests(d: &tempfile::TempDir) -> Vec<String> {
    let log = std::fs::read_to_string(d.path().join("log")).unwrap_or_default();
    log.lines().map(str::to_owned).collect()
}

fn limits(time_ms: u64, output: u64) -> Limits {
    Limits { time: Duration::from_millis(time_ms), output, memory: None }
}

fn note<'a>(notes: &'a [String], what: &str) -> Option<&'a String> {
    notes.iter().find(|n| n.contains(what))
}

#[test]
fn a_file_that_takes_too_long_is_timed_out_alone_once() {
    let (d, root, files) = setup("case \"$req\" in *Slow.sol*) exec sleep 10;; esac");
    let analyzer = SolAnalyzer::default().with_worker(worker(&d)).with_limits(limits(500, 1 << 20));
    let started = std::time::Instant::now();
    analyzer.analyze(&root, &files);
    let notes = analyzer.notes();
    let slow = note(&notes, "took longer than the time limit").expect("a timed-out note");
    assert!(slow.starts_with("1 Solidity file(s)") && slow.ends_with("src/Slow.sol"), "{slow}");
    // Halved down to it, 8, 4, 2 and 1 file(s), so log2 8 + 1 runs at the
    // limit; timed out alone once, and not tried again for the
    // syntax-level lints.
    let runs = requests(&d);
    assert_eq!(runs.iter().filter(|r| r.contains("Slow.sol")).count(), 4, "{runs:?}");
    assert!(runs.iter().all(|r| !r.contains("\"syntax\":true")), "{runs:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(analyzer.error().is_none());
}

#[test]
fn a_group_too_big_for_the_time_limit_is_halved_and_all_linted() {
    // 250 ms a file: the whole project is over the 1.5 s limit, half of
    // it is not.
    let (d, root, files) = setup(
        "n=$(printf '%s' \"$req\" | grep -o '[.]sol\"' | wc -l)\n\
         exec sleep $(awk \"BEGIN{print $n * 0.25}\")",
    );
    let analyzer =
        SolAnalyzer::default().with_worker(worker(&d)).with_limits(limits(1500, 1 << 20));
    analyzer.analyze(&root, &files);
    assert!(analyzer.notes().is_empty(), "every file is linted: {:?}", analyzer.notes());
    // The project, then each half; more halving only on a loaded machine.
    let runs = requests(&d);
    assert!(runs.len() >= 3 && runs.len() < 2 * NAMES.len(), "{runs:?}");
}

#[test]
fn a_file_over_the_memory_limit_is_named_for_it() {
    // The worker's status for a run its watchdog ended for its memory.
    let (d, root, files) = setup("exit 4");
    let analyzer = SolAnalyzer::default()
        .with_worker(worker(&d))
        .with_limits(Limits { memory: Some(64 << 20), ..limits(5000, 1 << 20) });
    analyzer.analyze(&root, &files[..2]);
    let notes = analyzer.notes();
    let over = note(&notes, "more than the memory limit").expect("{notes:?}");
    assert!(over.starts_with("2 Solidity file(s)") && over.contains("(64 MiB)"), "{over}");
    assert!(note(&notes, "could not be read").is_none(), "{notes:?}");
    // No syntax-level retry: the whole pair, then each file.
    assert_eq!(requests(&d).len(), 3);
}

#[test]
fn the_time_budget_bounds_the_scan_and_names_what_it_did_not_reach() {
    let (d, root, files) = setup("exec sleep 10");
    let analyzer = SolAnalyzer::default()
        .with_worker(worker(&d))
        .with_limits(limits(300, 1 << 20))
        .with_time_budget(Duration::from_millis(1000));
    let started = std::time::Instant::now();
    analyzer.analyze(&root, &files);
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    let notes = analyzer.notes();
    let unreached = note(&notes, "were not reached in the time allowed").expect("{notes:?}");
    // Every file is named, as timed out or as not reached.
    let count = |n: Option<&String>| -> usize {
        n.and_then(|n| n.split(' ').next()?.parse().ok()).unwrap_or(0)
    };
    assert_eq!(count(Some(unreached)) + count(note(&notes, "took longer")), NAMES.len());
    // No file is timed out alone twice.
    for name in NAMES {
        let alone = format!("\"files\":[\"{}\"]", root.join(format!("src/{name}.sol")).display());
        let runs = requests(&d);
        assert!(runs.iter().filter(|r| r.contains(&alone)).count() <= 1, "{runs:?}");
    }
    assert!(analyzer.error().is_none());
}

#[test]
fn a_spent_budget_runs_nothing() {
    let (d, root, files) = setup("exit 0");
    let analyzer = SolAnalyzer::default().with_worker(worker(&d)).with_time_budget(Duration::ZERO);
    assert!(analyzer.analyze(&root, &files).is_empty());
    assert!(requests(&d).is_empty());
    let notes = analyzer.notes();
    let unreached = note(&notes, "were not reached").expect("{notes:?}");
    assert!(unreached.starts_with("8 Solidity file(s)"), "{unreached}");
    assert!(unreached.ends_with(", and 3 more"), "{unreached}");
    // The same in this process.
    let analyzer = SolAnalyzer::default().with_time_budget(Duration::ZERO);
    analyzer.analyze(&root, &files);
    assert!(note(&analyzer.notes(), "were not reached").is_some());
}

#[test]
fn a_run_that_writes_too_much_is_stopped() {
    let (d, root, files) = setup("exec yes");
    let analyzer = SolAnalyzer::default().with_worker(worker(&d)).with_limits(limits(5000, 1000));
    let started = std::time::Instant::now();
    assert!(analyzer.analyze(&root, &files[..2]).is_empty());
    assert!(started.elapsed() < Duration::from_secs(5), "stopped at the cap, not the time");
    let notes = analyzer.notes();
    let skipped = note(&notes, "could not be read or parsed").expect("{notes:?}");
    assert!(skipped.starts_with("2 Solidity file(s)"), "{skipped}");
    assert!(note(&notes, "took longer").is_none(), "{notes:?}");
}

#[test]
fn a_worker_that_cannot_be_started_is_an_error_not_a_note() {
    let (_d, root, files) = setup("exit 0");
    let missing = Path::new("/nonexistent/worker");
    let analyzer = SolAnalyzer::default().with_worker(Some(missing.to_owned()));
    assert!(analyzer.analyze(&root, &files).is_empty());
    let error = analyzer.error().expect("an error");
    assert!(error.contains("could not be started") && error.contains("/nonexistent/worker"));
    // The files are not reported as ones that could not be linted.
    let notes = analyzer.notes();
    assert!(notes.iter().all(|n| !n.contains("Solidity file(s)")), "{notes:?}");
    // A worker that starts and fails is not an error of the scan.
    let (d, root, files) = setup("exit 3");
    let analyzer = SolAnalyzer::default().with_worker(worker(&d));
    analyzer.analyze(&root, &files);
    assert!(analyzer.error().is_none());
    assert!(note(&analyzer.notes(), "could not be read or parsed").is_some());
}

#[test]
fn a_budget_too_large_to_add_is_no_budget() {
    let (d, root, files) = setup("exit 0");
    let analyzer = SolAnalyzer::default().with_worker(worker(&d)).with_time_budget(Duration::MAX);
    analyzer.analyze(&root, &files);
    assert!(analyzer.notes().is_empty(), "{:?}", analyzer.notes());
    assert_eq!(requests(&d).len(), 1);
}
