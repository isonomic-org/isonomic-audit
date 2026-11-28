// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The store under contention and after crashes: claims by two processes on
//! one store, interrupted writes, dead-pid and one-hour stale claims, and
//! the interruption flush.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use isonomic_audit_core::clock::{FixedClock, iso_from_ms};
use isonomic_audit_core::lock::STALE_LOCK_MS;
use isonomic_audit_core::paths::DataRoot;
use isonomic_audit_core::run::{NewRun, create_run_meta, hostname};
use isonomic_audit_core::*;

const T0: i64 = 1_790_000_000_000;

fn store_at(dir: &Path, clock: Arc<FixedClock>) -> Store {
    Store::with_clock(DataRoot::new(dir.join("data")), clock)
}

fn seed(store: &Store, n: usize) -> Vec<FileRecord> {
    (0..n)
        .map(|i| {
            let r = FileRecord::new("p", &format!("src/f{i:03}.ts"));
            store.write_file_record(&r).unwrap();
            r
        })
        .collect()
}

fn running_run(store: &Store, clock: &FixedClock, pid: Option<u64>, host: Option<&str>) -> String {
    let mut meta = create_run_meta(
        clock,
        NewRun {
            project_id: "p",
            root_path: Path::new("."),
            kind: RunType::Process,
            scanner_config: None,
            processor_config: None,
            run_id: None,
        },
    )
    .unwrap();
    meta.pid = pid.map(Num::from);
    meta.hostname = host.map(str::to_owned);
    store.write_run_meta(&meta).unwrap();
    meta.run_id
}

fn locked(store: &Store, path: &str, run_id: &str, at_ms: i64) {
    let mut r = store.read_file_record("p", path).unwrap().unwrap();
    r.status = FileStatus::Processing;
    r.locked_by_run_id = Some(run_id.to_owned());
    r.locked_at = Some(iso_from_ms(at_ms));
    store.write_file_record(&r).unwrap();
}

#[test]
fn live_claims_are_respected_and_stale_ones_reclaimed() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(FixedClock::new(T0));
    let store = store_at(dir.path(), clock.clone());
    seed(&store, 4);
    // f000: held by a live run on this host (our own pid).
    let live = running_run(&store, &clock, Some(u64::from(std::process::id())), Some(&hostname()));
    locked(&store, "src/f000.ts", &live, T0);
    // f001: held by a run on this host whose pid is dead.
    let dead = running_run(&store, &clock, Some(0x7fff_fff0), Some(&hostname()));
    locked(&store, "src/f001.ts", &dead, T0);
    // f002: held by a live-looking run on another host, locked 59 minutes ago.
    let remote = running_run(&store, &clock, Some(1), Some("elsewhere"));
    locked(&store, "src/f002.ts", &remote, T0 - STALE_LOCK_MS + 60_000);
    // f003: held by a run whose metadata is missing.
    locked(&store, "src/f003.ts", "20260101000000-00000000000000aa", T0);

    let me = running_run(&store, &clock, Some(u64::from(std::process::id())), Some(&hostname()));
    let all = store.load_all_file_records("p").unwrap();
    let claimed: Vec<String> =
        store.claim("p", &me, &all, false).unwrap().into_iter().map(|r| r.file_path).collect();
    assert_eq!(claimed, ["src/f001.ts", "src/f003.ts"]);

    // An hour on, the remote claim is stale too.
    clock.advance(60_000);
    let all = store.load_all_file_records("p").unwrap();
    let claimed: Vec<String> =
        store.claim("p", &me, &all, false).unwrap().into_iter().map(|r| r.file_path).collect();
    assert!(claimed.contains(&"src/f002.ts".to_owned()));
    assert!(!claimed.contains(&"src/f000.ts".to_owned()));
    // Force mode (direct invocation) takes even a live claim.
    let claimed = store.claim("p", &me, &all, true).unwrap();
    assert_eq!(claimed.len(), 4);
}

#[test]
fn a_finished_run_frees_its_claims_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(FixedClock::new(T0));
    let store = Arc::new(store_at(dir.path(), clock.clone()));
    seed(&store, 1);
    let owner = running_run(&store, &clock, Some(u64::from(std::process::id())), Some(&hostname()));
    locked(&store, "src/f000.ts", &owner, T0);
    let r = store.read_file_record("p", "src/f000.ts").unwrap().unwrap();
    assert!(!store.is_reclaimable_lock(&r));
    // An interruption flips the run to error, as the signal handler does.
    let guard = shutdown::register_active_run(store.clone(), "p", &owner);
    assert_eq!(shutdown::flush(), 1);
    drop(guard);
    assert!(store.is_reclaimable_lock(&r));
    assert_eq!(store.read_run_meta("p", &owner).unwrap().phase, RunPhase::Error);
    // A finished run is never flipped back.
    let done = running_run(&store, &clock, None, None);
    store.complete_run("p", &done, RunPhase::Done, None).unwrap();
    let _g = shutdown::register_active_run(store.clone(), "p", &done);
    assert_eq!(shutdown::flush(), 0);
    assert_eq!(store.read_run_meta("p", &done).unwrap().phase, RunPhase::Done);
}

#[test]
fn interrupted_writes_leave_the_old_record() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(FixedClock::new(T0));
    let store = store_at(dir.path(), clock);
    seed(&store, 1);
    let path = store.root().file_record_path("p", "src/f000.ts").unwrap();
    // A writer killed mid-write leaves only its temp file behind.
    std::fs::write(path.with_extension("json.tmp-999-abc"), "{\"filePath\":").unwrap();
    let r = store.read_file_record("p", "src/f000.ts").unwrap().unwrap();
    assert_eq!(r.status, FileStatus::Pending);
    assert_eq!(store.load_all_file_records("p").unwrap().len(), 1);
    // A truncated record (from an older, non-atomic writer) is skipped with a warning.
    std::fs::write(&path, "{\"filePath\":").unwrap();
    assert!(store.read_file_record("p", "src/f000.ts").unwrap().is_none());
    assert!(store.take_warnings().iter().any(|w| w.contains("unreadable file record")));
}

#[test]
fn a_truncated_project_json_is_repaired() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_at(dir.path(), Arc::new(FixedClock::new(T0)));
    let root = dir.path().join("project");
    std::fs::create_dir_all(&root).unwrap();
    let cfg = store.root().project_config_path("test-project").unwrap();
    std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
    std::fs::write(&cfg, "{\"projectId\":").unwrap();
    let project = store.ensure_project("test-project", &root).unwrap();
    assert_eq!(project.root_path, std::path::absolute(&root).unwrap().display().to_string());
    assert_eq!(project.github_url, None, "not a git checkout");
    let names: Vec<_> = std::fs::read_dir(cfg.parent().unwrap())
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(names.len(), 1, "no temp files left: {names:?}");
}

#[test]
fn runs_list_newest_first() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(FixedClock::new(T0));
    let store = store_at(dir.path(), clock.clone());
    let a = running_run(&store, &clock, None, None);
    clock.advance(5_000);
    let b = running_run(&store, &clock, None, None);
    std::fs::write(store.root().runs_dir("p").unwrap().join("broken.json"), "{").unwrap();
    let ids: Vec<_> = store.list_runs("p").unwrap().into_iter().map(|m| m.run_id).collect();
    assert_eq!(ids, [b, a]);
}

// --- Two processes on one store ---

const WORKER_ENV: &str = "ISONOMIC_AUDIT_TEST_CLAIM_DIR";

/// Re-entered in a child process by `two_processes_never_share_a_claim`.
#[test]
#[ignore = "run as a child process"]
fn claim_worker() {
    let Ok(dir) = std::env::var(WORKER_ENV) else { return };
    let dir = PathBuf::from(dir);
    let store = Store::new(DataRoot::new(dir.join("data")));
    let clock = isonomic_audit_core::clock::SystemClock;
    let meta = create_run_meta(
        &clock,
        NewRun {
            project_id: "p",
            root_path: Path::new("."),
            kind: RunType::Process,
            scanner_config: None,
            processor_config: None,
            run_id: None,
        },
    )
    .unwrap();
    store.write_run_meta(&meta).unwrap();
    let mut mine = Vec::new();
    loop {
        let all = store.load_all_file_records("p").unwrap();
        let pending: Vec<_> =
            all.into_iter().filter(|r| r.status == FileStatus::Pending).take(7).collect();
        if pending.is_empty() {
            break;
        }
        mine.extend(
            store
                .claim("p", &meta.run_id, &pending, false)
                .unwrap()
                .into_iter()
                .map(|r| r.file_path),
        );
    }
    std::fs::write(dir.join(format!("claimed-{}", meta.run_id)), mine.join("\n")).unwrap();
    // Stay alive, holding the claims, until both workers are done: a dead
    // owner's claims are rightly free to take.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !dir.join("release").exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn two_processes_never_share_a_claim() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(DataRoot::new(dir.path().join("data")));
    seed(&store, 60);
    let exe = std::env::current_exe().unwrap();
    let children: Vec<_> = (0..2)
        .map(|_| {
            Command::new(&exe)
                .args(["--ignored", "--exact", "claim_worker", "--test-threads=1"])
                .env(WORKER_ENV, dir.path())
                .spawn()
                .unwrap()
        })
        .collect();
    let done = || {
        std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("claimed-"))
            .count()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while done() < 2 && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::fs::write(dir.path().join("release"), "").unwrap();
    for mut c in children {
        assert!(c.wait().unwrap().success());
    }
    let mut seen = std::collections::HashMap::new();
    for entry in std::fs::read_dir(dir.path()).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(run) = name.strip_prefix("claimed-") {
            for path in
                std::fs::read_to_string(entry.path()).unwrap().lines().filter(|l| !l.is_empty())
            {
                if let Some(other) = seen.insert(path.to_owned(), run.to_owned()) {
                    panic!("{path} claimed by both {other} and {run}");
                }
            }
        }
    }
    assert_eq!(seen.len(), 60, "every file claimed exactly once");
}
