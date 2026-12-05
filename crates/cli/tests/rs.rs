// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Rust analysis from the command line (spec 5.10): in a project that
//! touches a chain, C8's detectors land in the records as candidates, and
//! a file that ends its run costs only itself.

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;

fn bin(cwd: &Path) -> Command {
    let mut c = Command::cargo_bin("isonomic-audit").unwrap();
    c.current_dir(cwd)
        .env_remove("ISONOMIC_AUDIT_DATA_ROOT")
        .env_remove("ISONOMIC_AUDIT_ADVISORY_DB")
        .env_remove("ISONOMIC_AUDIT_ADVISORY_SNAPSHOT")
        .env("NO_COLOR", "1");
    c
}

fn run(c: &mut Command) -> (i32, String) {
    let o = c.output().unwrap();
    let s = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    (o.status.code().unwrap_or(-1), s)
}

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

const SIGNER: &str = "pub fn sign(key: Option<[u8; 32]>) -> [u8; 32] {\n    key.unwrap()\n}\n";

fn make_repo(dependency: &str) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("id");
    let manifest = format!("[package]\nname = \"id\"\n\n[dependencies]\n{dependency} = \"1\"\n");
    write(&repo, "Cargo.toml", &manifest);
    write(&repo, "src/lib.rs", SIGNER);
    (d, repo)
}

fn slugs(repo: &Path, rel: &str) -> Vec<String> {
    let path = repo.join(".isonomic-audit/data/id/files").join(format!("{rel}.json"));
    let Ok(text) = fs::read_to_string(path) else { return Vec::new() };
    let record: serde_json::Value = serde_json::from_str(&text).unwrap();
    let candidates = record["candidates"].as_array().cloned().unwrap_or_default();
    candidates.iter().filter_map(|c| c["vulnSlug"].as_str().map(str::to_owned)).collect()
}

#[test]
fn a_chain_project_gets_the_rust_detectors() {
    let (_d, repo) = make_repo("alloy");
    let (code, s) = run(bin(&repo).args(["scan", "--project-id", "id", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert!(slugs(&repo, "src/lib.rs").contains(&"rs-unsafe-unwrap".to_owned()), "{s}");
    assert!(slugs(&repo, "Cargo.toml").contains(&"rs-overflow-check".to_owned()), "{s}");
}

#[test]
fn other_rust_projects_do_not() {
    let (_d, repo) = make_repo("serde");
    let (code, s) = run(bin(&repo).args(["scan", "--project-id", "id", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert!(slugs(&repo, "src/lib.rs").iter().all(|slug| !slug.starts_with("rs-")), "{s}");
}

#[test]
fn a_file_that_ends_its_run_costs_only_itself() {
    let (_d, repo) = make_repo("alloy");
    // Nested deeply enough to end the process that parses it.
    let deep = format!("pub fn f() -> u8 {{ {}1{} }}\n", "(".repeat(200_000), ")".repeat(200_000));
    write(&repo, "src/deep.rs", &deep);
    // Read before it in the same run, and after it in the next.
    write(&repo, "src/before.rs", SIGNER);
    let (code, s) = run(bin(&repo).args(["scan", "--project-id", "id", "--root", "."]));
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("1 Rust file(s) could not be read or parsed"), "{s}");
    assert!(s.ends_with("src/deep.rs\n") || s.contains("src/deep.rs"), "{s}");
    assert!(slugs(&repo, "src/lib.rs").contains(&"rs-unsafe-unwrap".to_owned()), "{s}");
    assert_eq!(slugs(&repo, "src/before.rs"), ["rs-unsafe-unwrap"], "{s}");
}

#[test]
fn a_worker_that_runs_out_of_time_keeps_what_it_answered() {
    use isonomic_audit_core::registry::ProjectAnalyzer;
    use isonomic_audit_rs::analyzer::RsAnalyzer;
    use std::time::{Duration, Instant};

    let d = tempfile::tempdir().unwrap();
    write(d.path(), "src/before.rs", SIGNER);
    // Some seconds of work for the worker, near the largest file read.
    let line = "    let _ = a.b(c)[d] + e * (f / g) ^ h;\n";
    write(d.path(), "src/slow.rs", &format!("fn f() {{\n{}}}\n", line.repeat(95_000)));
    write(d.path(), "src/after.rs", SIGNER);
    let worker = PathBuf::from(env!("CARGO_BIN_EXE_isonomic-audit"));
    let analyzer =
        RsAnalyzer::default().with_worker(Some(worker)).with_time_budget(Duration::from_secs(1));
    let files: Vec<PathBuf> =
        ["src/before.rs", "src/slow.rs", "src/after.rs"].iter().map(PathBuf::from).collect();
    let started = Instant::now();
    let found: Vec<String> = analyzer
        .analyze(d.path(), &files)
        .into_iter()
        .map(|(path, c)| format!("{}:{} {}", path.display(), c.line_numbers[0], c.vuln_slug))
        .collect();
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    assert_eq!(found, ["src/before.rs:2 rs-unsafe-unwrap"]);
    assert_eq!(
        analyzer.notes(),
        ["2 Rust file(s) were not reached in the time allowed and were not analysed: \
          src/slow.rs, src/after.rs"]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_worker_whose_scan_is_gone_ends() {
    use std::io::BufRead;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    // A parent that starts a worker and is then killed. The worker waits
    // on a request that never comes: its input is held open here to the
    // end of the test, since waiting on the parent would close it.
    let worker = env!("CARGO_BIN_EXE_isonomic-audit");
    let mut parent = std::process::Command::new("/bin/sh")
        // An asynchronous command's input is `/dev/null` before its own
        // redirections, so the input is kept on another descriptor first.
        .args(["-c", "exec 3<&0; \"$0\" rs-worker <&3 3<&- & echo $!; wait", worker])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(parent.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let pid: u32 = line.trim().parse().unwrap();
    // Gone, or a zombie nobody has reaped yet.
    let running = || {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|stat| stat.rsplit(')').next().is_some_and(|r| !r.trim().starts_with('Z')))
    };
    std::thread::sleep(Duration::from_millis(300));
    assert!(running(), "the worker waits for its request");
    let _input = parent.stdin.take();
    parent.kill().unwrap();
    parent.wait().unwrap();
    let killed = Instant::now();
    while running() && killed.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!running(), "the worker outlived its scan");
}

/// Checked advisory files, as a release's snapshot gives them, reach the
/// worker process itself: no directory is named, so none can be read in
/// place of the bytes that were checked.
#[test]
fn checked_advisory_files_reach_the_worker() {
    use isonomic_audit_core::registry::ProjectAnalyzer;
    use isonomic_audit_rs::analyzer::RsAnalyzer;

    let case =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../rs/testdata/ours/known-vulnerabilities");
    let text = fs::read_to_string(case.join("db/crates/shaky/RUSTSEC-0000-0001.md")).unwrap();
    let d = tempfile::tempdir().unwrap();
    fs::copy(case.join("vulnerable-1.lock"), d.path().join("Cargo.lock")).unwrap();
    let worker = PathBuf::from(env!("CARGO_BIN_EXE_isonomic-audit"));
    let analyzer = RsAnalyzer::default()
        .with_worker(Some(worker))
        .with_advisory_db(Some(d.path().join("not-read")))
        .with_advisory_files(vec![text]);
    let found: Vec<String> = analyzer
        .analyze(d.path(), &[PathBuf::from("Cargo.lock")])
        .into_iter()
        .map(|(path, c)| format!("{}:{} {}", path.display(), c.line_numbers[0], c.vuln_slug))
        .collect();
    assert_eq!(found, ["Cargo.lock:10 rs-known-vulnerabilities"]);
    assert!(analyzer.notes().is_empty(), "{:?}", analyzer.notes());
    // With no files at all, nothing is found, and the directory is not read.
    let empty = RsAnalyzer::default().with_advisory_files(Vec::new());
    assert!(empty.analyze(d.path(), &[PathBuf::from("Cargo.lock")]).is_empty());
}
