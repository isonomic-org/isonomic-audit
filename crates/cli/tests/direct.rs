// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `process` direct mode end to end against the fake model server: exit
//! codes, --fail-on, the PR comment, --public, an empty diff, conflicting
//! sources, and a project created on the fly.

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use isonomic_audit_testkit::fake_server::{FakeServer, Step};
use serde_json::json;

fn bin(cwd: &Path) -> Command {
    let mut c = Command::cargo_bin("isonomic-audit").unwrap();
    c.current_dir(cwd).env_remove("ISONOMIC_AUDIT_DATA_ROOT").env("NO_COLOR", "1");
    c
}

fn run(c: &mut Command) -> (i32, String) {
    let o = c.output().unwrap();
    let s = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    (o.status.code().unwrap_or(-1), s)
}

async fn cli(repo: &Path, args: &[&str]) -> (i32, String) {
    let (r, a): (PathBuf, Vec<String>) =
        (repo.to_path_buf(), args.iter().map(|s| s.to_string()).collect());
    tokio::task::spawn_blocking(move || run(bin(&r).args(&a))).await.unwrap()
}

fn git(repo: &Path, args: &[&str]) {
    let ok = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

/// A committed repo with src/a.ts and src/b.ts, configured for the fake
/// server; nothing scanned yet.
fn repo(base_url: &str) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("my-app");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/a.ts"), "const q = \"SELECT \" + req.query.id;\ndb.query(q);\n")
        .unwrap();
    fs::write(repo.join("src/b.ts"), "export const x = 1;\n").unwrap();
    let (code, s) = run(bin(&repo).arg("init"));
    assert_eq!(code, 0, "{s}");
    let cfg = repo.join(".isonomic-audit/audit.toml");
    let mut text = fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "\n[ai]\nmode = \"local\"\nbaseUrl = \"{base_url}\"\nmodel = \"fake-model\"\n"
    ));
    fs::write(&cfg, text).unwrap();
    fs::write(repo.join(".gitignore"), ".isonomic-audit/\n").unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "base"]);
    (d, repo)
}

fn answer(path: &str, sev: &str) -> Step {
    let finding = json!({
        "severity": sev, "vulnSlug": "sql-injection", "title": "SQL built from req.query",
        "description": "req.query.id is concatenated into SQL", "lineNumbers": [1],
        "recommendation": "Bind parameters", "confidence": "high",
    });
    Step::text(&format!("```json\n{}\n```", json!([{"filePath": path, "findings": [finding]}])))
}

fn clean(path: &str) -> Step {
    Step::text(&format!("```json\n{}\n```", json!([{"filePath": path, "findings": []}])))
}

fn no_refusal() -> Step {
    Step::text("```json\n{\"refused\": false, \"skipped\": []}\n```")
}

#[tokio::test(flavor = "multi_thread")]
async fn files_with_a_finding_exit_1_and_write_the_comment() {
    let server = FakeServer::start(vec![answer("src/a.ts", "HIGH"), no_refusal()]).await;
    let (_d, repo) = repo(&server.base_url);
    let (code, s) =
        cli(&repo, &["process", "--files", "src/a.ts,missing.ts", "--comment-out", "out/c.md"])
            .await;
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("Source: files:cli") && s.contains("Files: 1"), "{s}");
    assert!(s.contains("1 new finding(s) — exiting 1"), "{s}");
    let md = fs::read_to_string(repo.join("out/c.md")).unwrap();
    assert!(md.starts_with("## Isonomic Audit found 1 finding\n"), "{md}");
    assert!(md.contains("### HIGH · `src/a.ts:L1`"), "{md}");
    assert!(md.contains("scope: `files:cli`"), "{md}");
    assert_eq!(server.remaining(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn fail_on_counts_only_findings_at_or_above() {
    let server = FakeServer::start(vec![answer("src/a.ts", "MEDIUM"), no_refusal()]).await;
    let (_d, repo) = repo(&server.base_url);
    let (code, s) = cli(&repo, &["process", "--files", "src/a.ts", "--fail-on", "HIGH"]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Findings: 1"), "{s}");
    assert!(s.contains("No findings at or above HIGH."), "{s}");
    let (code, s) = cli(&repo, &["process", "--files", "src/a.ts", "--fail-on", "SEVERE"]).await;
    assert_ne!(code, 0);
    assert!(s.contains("--fail-on must be one of"), "{s}");
}

#[tokio::test(flavor = "multi_thread")]
async fn diff_investigates_changed_files_even_without_hits() {
    let server = FakeServer::start(vec![clean("src/b.ts"), no_refusal()]).await;
    let (_d, repo) = repo(&server.base_url);
    let (code, s) = cli(&repo, &["process", "--diff", "HEAD"]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Nothing to process — exit 0."), "{s}");
    fs::write(repo.join("src/b.ts"), "export const x = 2;\n").unwrap();
    let (code, s) = cli(&repo, &["process", "--diff", "HEAD"]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Source: git-diff:HEAD") && s.contains("0 candidate(s) across 1 file(s)"));
    assert!(s.contains("No findings."), "{s}");
    assert_eq!(server.remaining(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn public_keeps_details_out_of_comment_and_log() {
    let server = FakeServer::start(vec![answer("src/a.ts", "CRITICAL"), no_refusal()]).await;
    let (_d, repo) = repo(&server.base_url);
    let (code, s) = cli(
        &repo,
        &[
            "process",
            "--files",
            "src/a.ts",
            "--public",
            "--comment-out",
            "c.md",
            "--fail-on",
            "HIGH",
        ],
    )
    .await;
    assert_eq!(code, 1, "{s}");
    let md = fs::read_to_string(repo.join("c.md")).unwrap();
    assert!(md.contains("CRITICAL ×1"), "{md}");
    for secret in ["src/a.ts", "SQL built", "concatenated", "Bind parameters"] {
        assert!(!md.contains(secret), "{secret} in comment:\n{md}");
        assert!(!s.contains(secret), "{secret} in log:\n{s}");
    }
}

#[test]
fn conflicting_sources_and_standard_mode_flags() {
    let (_d, repo) = repo("http://127.0.0.1:9");
    let (code, s) = run(bin(&repo).args(["process", "--diff-staged", "--files", "src/a.ts"]));
    assert_ne!(code, 0);
    assert!(s.contains("Conflicting file sources: --diff-staged, --files. Pick exactly one."));
    let (code, s) = run(bin(&repo).args(["process", "--fail-on", "HIGH"]));
    assert_ne!(code, 0);
    assert!(s.contains("apply to direct mode only"), "{s}");
}

#[tokio::test(flavor = "multi_thread")]
async fn creates_an_undeclared_project() {
    let server = FakeServer::start(vec![clean("x.ts"), no_refusal()]).await;
    let (_d, repo) = repo(&server.base_url);
    let other = repo.parent().unwrap().join("other");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("x.ts"), "export {};\n").unwrap();
    let root = other.to_string_lossy().into_owned();
    let (code, s) =
        cli(&repo, &["process", "--project-id", "side", "--root", &root, "--files", "x.ts"]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Auto-created project at"), "{s}");
    assert!(repo.join(".isonomic-audit/data/side/files/x.ts.json").exists());
}

/// The CI sequence with no project declared: direct mode creates one, and
/// `revalidate` and `status` then find it without `--project-id`.
#[tokio::test(flavor = "multi_thread")]
async fn later_commands_find_the_project_direct_mode_created() {
    let verdict = json!([{"findingId": "F1", "verdict": "true-positive", "reasoning": "checked"}]);
    let server = FakeServer::start(vec![
        answer("src/a.ts", "HIGH"),
        no_refusal(),
        Step::text(&format!("```json\n{verdict}\n```")),
        no_refusal(),
    ])
    .await;
    let (_d, repo) = repo(&server.base_url);
    let cfg = repo.join(".isonomic-audit/audit.toml");
    fs::write(
        &cfg,
        format!(
            "[ai]\nmode = \"local\"\nbaseUrl = \"{}\"\nmodel = \"fake-model\"\n",
            server.base_url
        ),
    )
    .unwrap();
    let (code, s) = cli(&repo, &["process", "--files", "src/a.ts", "--fail-on", "CRITICAL"]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Auto-created project at"), "{s}");
    let (code, s) = cli(&repo, &["revalidate", "--fail-on", "HIGH"]).await;
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("1 finding(s) at or above HIGH still standing"), "{s}");
    let (code, s) = cli(&repo, &["status"]).await;
    assert_eq!(code, 0, "{s}");
    assert_eq!(server.remaining(), 0);
}

/// A budget that stops the run before every file was investigated is not
/// a clean review: exit 1 even though nothing was found.
#[tokio::test(flavor = "multi_thread")]
async fn a_budget_stop_exits_1() {
    let server = FakeServer::start(vec![clean("src/a.ts"), no_refusal()]).await;
    let (_d, first) = repo(&server.base_url);
    let args = [
        "process",
        "--files",
        "src/a.ts,src/b.ts",
        "--concurrency",
        "1",
        "--batch-size",
        "1",
        "--max-tokens",
        "50",
    ];
    let (code, s) = cli(&first, &args).await;
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("Stopped at the token limit"), "{s}");
    assert!(s.contains("the investigation was cut short"), "{s}");
    assert!(!s.contains("No findings."), "{s}");

    // The cap tripping inside the only batch is not a clean review either.
    let server = FakeServer::start(vec![clean("src/a.ts"), no_refusal()]).await;
    let (_d2, only) = repo(&server.base_url);
    let (code, s) = cli(&only, &["process", "--files", "src/a.ts", "--max-tokens", "50"]).await;
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("Stopped at the token limit"), "{s}");
    assert!(!s.contains("No findings."), "{s}");
}

/// `[sol] chains` reaches a direct-mode run's prompt too.
#[tokio::test(flavor = "multi_thread")]
async fn sol_chains_reach_a_direct_run() {
    use isonomic_audit_core::chains::known_chains;
    let l2 = known_chains().iter().find(|c| c.l2).unwrap();
    let server = FakeServer::start(vec![clean("src/Sale.sol"), no_refusal()]).await;
    let (_d, repo) = repo(&server.base_url);
    fs::write(repo.join("src/Sale.sol"), "contract Sale {}\n").unwrap();
    let cfg = repo.join(".isonomic-audit/audit.toml");
    let text = fs::read_to_string(&cfg).unwrap();
    fs::write(&cfg, format!("{text}\n[sol]\nchains = [\"{}\"]\n", l2.name)).unwrap();
    let (code, s) = cli(&repo, &["process", "--files", "src/Sale.sol", "--lenses", "none"]).await;
    assert_eq!(code, 0, "{s}");
    let first = server.requests().first().map(|r| r.to_string()).unwrap_or_else(|| s.clone());
    assert!(first.contains("### Solidity") && first.contains("### L2 deployment"), "{first}");
}

/// `[sol] profiles` reaches a direct-mode run's prompt too.
#[tokio::test(flavor = "multi_thread")]
async fn sol_profiles_reach_a_direct_run() {
    let server = FakeServer::start(vec![clean("src/Sale.sol"), no_refusal()]).await;
    let (_d, repo) = repo(&server.base_url);
    fs::write(repo.join("src/Sale.sol"), "contract Sale {}\n").unwrap();
    let cfg = repo.join(".isonomic-audit/audit.toml");
    let text = fs::read_to_string(&cfg).unwrap();
    fs::write(&cfg, format!("{text}\n[sol]\nprofiles = [\"governance\"]\n")).unwrap();
    let (code, s) = cli(&repo, &["process", "--files", "src/Sale.sol", "--lenses", "none"]).await;
    assert_eq!(code, 0, "{s}");
    let first = server.requests().first().map(|r| r.to_string()).unwrap_or_else(|| s.clone());
    assert!(first.contains("### Protocol threat profile: Governance"), "{first}");
}
