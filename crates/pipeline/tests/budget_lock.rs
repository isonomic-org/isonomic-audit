// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The budget file's update lock: only a live holder blocks an update. A
//! lock file left behind, or one whose holder was killed, does not.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use isonomic_audit_pipeline::{BudgetFile, Budgets};

/// Set in the child that [`lock_holder`] runs as.
const HOLD: &str = "ISONOMIC_AUDIT_TEST_HOLD_BUDGET_LOCK";

fn own() -> Budgets {
    Budgets { max_tokens: Some(1000), ..Default::default() }
}

fn lock_path(p: &Path) -> PathBuf {
    PathBuf::from(format!("{}.lock", p.display()))
}

fn opened(dir: &Path) -> (PathBuf, BudgetFile) {
    let path = dir.join("budget.json");
    let (file, _) = BudgetFile::open(&path, &own(), 0).unwrap();
    (path, file)
}

fn open_lock(p: &Path) -> fs::File {
    OpenOptions::new().write(true).create(true).truncate(false).open(lock_path(p)).unwrap()
}

/// Not a test of its own: in the child, takes the lock, says so and waits
/// to be killed.
#[test]
fn lock_holder() {
    let Ok(path) = std::env::var(HOLD) else { return };
    let f = open_lock(Path::new(&path));
    f.lock().unwrap();
    let mut out = std::io::stdout();
    writeln!(out, "held").unwrap();
    out.flush().unwrap();
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn a_lock_file_left_behind_does_not_block() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("budget.json");
    // Left by a command that died, before the file and after it.
    fs::write(lock_path(&path), "").unwrap();
    let (file, b) = BudgetFile::open(&path, &own(), 0).unwrap();
    assert_eq!(b.max_tokens, Some(1000));
    let t = Instant::now();
    assert_eq!(file.spend(300, 0.0).unwrap().tokens_used, 300);
    assert_eq!(file.spend(200, 0.0).unwrap().tokens_used, 500);
    assert!(t.elapsed() < Duration::from_secs(2), "waited {:?}", t.elapsed());
    let (_, b) = BudgetFile::open(&path, &own(), 0).unwrap();
    assert_eq!(b.max_tokens, Some(500));
}

#[test]
fn a_live_holder_is_waited_for() {
    let dir = tempfile::tempdir().unwrap();
    let (path, file) = opened(dir.path());
    let held = open_lock(&path);
    held.lock().unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(held);
    });
    let t = Instant::now();
    assert_eq!(file.spend(10, 0.0).unwrap().tokens_used, 10);
    assert!(t.elapsed() >= Duration::from_millis(250), "did not wait: {:?}", t.elapsed());
    release.join().unwrap();
}

#[test]
fn a_holder_that_never_lets_go_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let (path, file) = opened(dir.path());
    let held = open_lock(&path);
    held.lock().unwrap();
    let err = file.spend(10, 0.0).unwrap_err().to_string();
    assert!(err.contains("another command is still updating it"), "{err}");
    assert!(err.contains(&path.display().to_string()), "{err}");
    drop(held);
    assert_eq!(file.read().unwrap().tokens_used, 0, "nothing was added");
}

#[test]
fn a_killed_holder_does_not_block() {
    let dir = tempfile::tempdir().unwrap();
    let (path, file) = opened(dir.path());
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "lock_holder", "--nocapture", "--test-threads=1"])
        .env(HOLD, &path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let out = BufReader::new(child.stdout.take().unwrap());
    let said = out.lines().map_while(Result::ok).any(|l| l.trim_end().ends_with("held"));
    assert!(said, "the child took the lock");
    assert!(open_lock(&path).try_lock().is_err(), "the child holds the lock");

    child.kill().unwrap();
    child.wait().unwrap();
    assert!(lock_path(&path).exists(), "the killed holder left its lock file");
    let t = Instant::now();
    assert_eq!(file.spend(40, 0.0).unwrap().tokens_used, 40);
    assert!(t.elapsed() < Duration::from_secs(2), "waited {:?}", t.elapsed());
}
