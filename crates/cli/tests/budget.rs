// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `--budget-file` and the usage rule end to end, through the binary
//! against the fake model server: `process` then `revalidate` sharing one
//! file, a command given a spent file making no request, direct mode
//! with a token limit against an endpoint that reports no usage, a
//! corrupt file refused with its path named; and what a run spent
//! reaching the file however it ends (failed, interrupted), a file that
//! cannot be updated not hiding the run's report, and a lock file left
//! behind not blocking anyone.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use assert_cmd::Command;
use isonomic_audit_testkit::fake_server::{FakeServer, Step};
use serde_json::{Value, json};

/// Tokens the fake server reports per reply, when it reports usage.
const PER_REPLY: u64 = 120;

fn bin(cwd: &Path) -> Command {
    let mut c = Command::cargo_bin("isonomic-audit").unwrap();
    // Run as under CI, where variant passes are off by default: these
    // scripts hold none.
    c.current_dir(cwd)
        .env_remove("ISONOMIC_AUDIT_DATA_ROOT")
        .env("NO_COLOR", "1")
        .env("CI", "true");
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

/// A project with one file holding a scanner hit, configured for the
/// fake server and scanned; and the path for a budget file beside it.
fn project(base_url: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("my-app");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/a.ts"),
        "const q = \"SELECT * FROM users WHERE id = \" + req.query.id;\ndb.query(q);\n",
    )
    .unwrap();
    let (code, s) = run(bin(&repo).arg("init"));
    assert_eq!(code, 0, "{s}");
    let cfg = repo.join(".isonomic-audit/audit.toml");
    let mut text = fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "\n[ai]\nmode = \"local\"\nbaseUrl = \"{base_url}\"\nmodel = \"fake-model\"\n"
    ));
    fs::write(&cfg, text).unwrap();
    let (code, s) = run(bin(&repo).arg("scan"));
    assert_eq!(code, 0, "{s}");
    let budget = d.path().join("job/budget.json");
    (d, repo, budget)
}

fn finding_answer() -> String {
    let finding = json!({
        "severity": "HIGH", "vulnSlug": "sql-injection", "title": "SQL built from req.query",
        "description": "req.query.id is concatenated into SQL", "lineNumbers": [1],
        "recommendation": "Bind parameters", "confidence": "high",
    });
    format!("```json\n{}\n```", json!([{"filePath": "src/a.ts", "findings": [finding]}]))
}

const NO_REFUSAL: &str = "```json\n{\"refused\": false, \"skipped\": []}\n```";

fn verdict() -> Step {
    let v = json!([{"findingId": "F1", "verdict": "true-positive", "reasoning": "checked"}]);
    Step::text(&format!("```json\n{v}\n```"))
}

/// A final answer from an endpoint that reports no token usage.
fn unmetered(text: &str) -> Step {
    Step::Json(json!({
        "id": "chatcmpl-fake",
        "object": "chat.completion",
        "created": 0,
        "model": "fake-model",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text},
            "finish_reason": "stop"}],
    }))
}

fn ledger(p: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap()
}

fn spent_file(p: &Path) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    let v = json!({"version": 1, "maxTokens": 500, "maxCostUsd": null, "deadlineMs": null,
        "requireUsage": false, "tokensUsed": 500, "costUsd": 0.0});
    fs::write(p, v.to_string()).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn process_then_revalidate_share_one_budget() {
    let server = FakeServer::start(vec![
        Step::text(&finding_answer()),
        Step::text(NO_REFUSAL),
        verdict(),
        Step::text(NO_REFUSAL),
    ])
    .await;
    let (_d, repo, budget) = project(&server.base_url);
    let b = budget.to_str().unwrap();

    // The first command creates the file from its own limit.
    let args = ["process", "--concurrency", "1", "--max-tokens", "300", "--budget-file", b];
    let (code, s) = cli(&repo, &args).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Budget file:"), "{s}");
    let after_process = server.requests().len() as u64;
    assert!(after_process > 0);
    let l = ledger(&budget);
    assert_eq!(l["maxTokens"], 300);
    assert_eq!(l["tokensUsed"], after_process * PER_REPLY, "{l}");
    let left = 300 - after_process * PER_REPLY;

    // The second runs under what is left, not its own larger limit: its
    // first reply crosses it.
    let args = ["revalidate", "--concurrency", "1", "--max-tokens", "100000", "--budget-file", b];
    let (code, s) = cli(&repo, &args).await;
    assert_eq!(code, 1, "{s}");
    assert!(s.contains(&format!("Token limit {left} reached")), "{s}");
    assert!(s.contains("Verdicts written so far are kept"), "{s}");
    let total = server.requests().len() as u64;
    assert!(total > after_process, "revalidate asked the model");
    let l = ledger(&budget);
    assert_eq!(l["maxTokens"], 300, "the first command's limit stays");
    assert_eq!(l["tokensUsed"], total * PER_REPLY, "every reply the server reported: {l}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_spent_budget_file_makes_no_request() {
    let server =
        FakeServer::start(vec![Step::text(&finding_answer()), Step::text(NO_REFUSAL)]).await;
    let (_d, repo, budget) = project(&server.base_url);
    let (code, s) = cli(&repo, &["process", "--concurrency", "1"]).await;
    assert_eq!(code, 0, "{s}");
    let before = server.requests().len();
    spent_file(&budget);
    let b = budget.to_str().unwrap();

    let (code, s) = cli(&repo, &["revalidate", "--max-tokens", "9000", "--budget-file", b]).await;
    assert_ne!(code, 0, "{s}");
    assert!(s.contains("Token limit 0 reached"), "{s}");
    assert_eq!(server.requests().len(), before, "no request reached the server");

    // Direct mode: a token stop is never a clean review.
    let (code, s) = cli(&repo, &["process", "--files", "src/a.ts", "--budget-file", b]).await;
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("Stopped at the token limit"), "{s}");
    assert_eq!(server.requests().len(), before, "no request reached the server");
    assert_eq!(ledger(&budget)["tokensUsed"], 500, "nothing was spent");
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_mode_with_a_token_limit_needs_usage() {
    let answer = finding_answer();
    let server = FakeServer::start(vec![unmetered(&answer), unmetered(NO_REFUSAL)]).await;
    let (_d, repo, _) = project(&server.base_url);
    let args = ["process", "--files", "src/a.ts", "--max-tokens", "100000", "--lenses", "none"];
    let (code, s) = cli(&repo, &args).await;
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("reported no token usage"), "{s}");
    assert!(!s.contains("panicked"), "{s}");

    // The same with usage reported: a finding, but no usage complaint.
    let server = FakeServer::start(vec![Step::text(&answer), Step::text(NO_REFUSAL)]).await;
    let (_d, repo, _) = project(&server.base_url);
    let (code, s) = cli(&repo, &args).await;
    assert!(!s.contains("reported no token usage"), "{s}");
    assert!(s.contains("1 new finding(s) — exiting 1"), "{s}");
    assert_eq!(code, 1, "{s}");

    // Without a token limit there is nothing to enforce.
    let server = FakeServer::start(vec![unmetered(&answer), unmetered(NO_REFUSAL)]).await;
    let (_d, repo, _) = project(&server.base_url);
    let (code, s) = cli(&repo, &["process", "--files", "src/a.ts", "--lenses", "none"]).await;
    assert!(!s.contains("reported no token usage"), "{s}");
    assert!(s.contains("1 new finding(s) — exiting 1"), "{s}");
    assert_eq!(code, 1, "{s}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_corrupt_budget_file_is_an_error_naming_it() {
    let server = FakeServer::start(vec![]).await;
    let (_d, repo, budget) = project(&server.base_url);
    fs::create_dir_all(budget.parent().unwrap()).unwrap();
    let b = budget.to_str().unwrap();
    for text in ["not a budget", "{\"version\": 1, \"tokensUsed\": -1}", "[]"] {
        fs::write(&budget, text).unwrap();
        for args in [
            vec!["process", "--budget-file", b],
            vec!["process", "--files", "src/a.ts", "--budget-file", b],
            vec!["revalidate", "--budget-file", b],
        ] {
            let (code, s) = cli(&repo, &args).await;
            assert_ne!(code, 0, "{args:?} {text}: {s}");
            assert!(s.contains(b), "{args:?} {text}: the path is named: {s}");
            assert!(!s.contains("panicked"), "{args:?} {text}: {s}");
            assert_eq!(fs::read_to_string(&budget).unwrap(), text, "the file is left alone");
        }
    }
    assert!(server.requests().is_empty());
}

/// Waits until the server has received `n` requests.
async fn received(server: &FakeServer, n: usize) {
    for _ in 0..1000 {
        if server.requests().len() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the server received {} of {n} requests", server.requests().len());
}

/// Makes every run's meta file under `dir` unreadable, so no run can be
/// closed.
fn break_runs(dir: &Path) {
    for e in fs::read_dir(dir).unwrap().filter_map(Result::ok) {
        let path = e.path();
        if path.is_dir() {
            break_runs(&path);
        } else if path.parent().is_some_and(|p| p.ends_with("runs")) {
            fs::write(&path, "not a run").unwrap();
        }
    }
}

const SLOW: Duration = Duration::from_secs(2);

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_process_still_adds_its_spend() {
    let server = FakeServer::start(vec![
        Step::text(&finding_answer()),
        Step::delay(SLOW, Step::text(NO_REFUSAL)),
    ])
    .await;
    let (d, repo, budget) = project(&server.base_url);
    let b = budget.to_str().unwrap().to_owned();
    let run = tokio::spawn(async move {
        cli(&repo, &["process", "--concurrency", "1", "--max-tokens", "9000", "--budget-file", &b])
            .await
    });
    received(&server, 2).await;
    break_runs(d.path());
    let (code, s) = run.await.unwrap();
    assert_ne!(code, 0, "the run could not be closed: {s}");
    assert!(!s.contains("panicked"), "{s}");
    assert_eq!(ledger(&budget)["tokensUsed"], 2 * PER_REPLY, "{s}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_revalidate_still_adds_its_spend() {
    let server = FakeServer::start(vec![
        Step::text(&finding_answer()),
        Step::text(NO_REFUSAL),
        verdict(),
        Step::delay(SLOW, Step::text(NO_REFUSAL)),
    ])
    .await;
    let (d, repo, budget) = project(&server.base_url);
    let (code, s) = cli(&repo, &["process", "--concurrency", "1"]).await;
    assert_eq!(code, 0, "{s}");
    let b = budget.to_str().unwrap().to_owned();
    let run = tokio::spawn(async move {
        cli(&repo, &["revalidate", "--concurrency", "1", "--budget-file", &b]).await
    });
    received(&server, 4).await;
    break_runs(d.path());
    let (code, s) = run.await.unwrap();
    assert_ne!(code, 0, "the run could not be closed: {s}");
    assert!(!s.contains("panicked"), "{s}");
    assert_eq!(ledger(&budget)["tokensUsed"], 2 * PER_REPLY, "only revalidate's replies: {s}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_process_still_adds_its_spend() {
    let server = FakeServer::start(vec![
        Step::text(&finding_answer()),
        Step::delay(Duration::from_secs(30), Step::text(NO_REFUSAL)),
    ])
    .await;
    let (_d, repo, budget) = project(&server.base_url);
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("isonomic-audit"))
        .current_dir(&repo)
        .env_remove("ISONOMIC_AUDIT_DATA_ROOT")
        .env("NO_COLOR", "1")
        .env("CI", "true")
        .args(["process", "--concurrency", "1", "--budget-file", budget.to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    received(&server, 2).await;
    let pid = child.id().to_string();
    let sent = std::process::Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(sent.success());
    let status = tokio::task::spawn_blocking(move || child.wait().unwrap()).await.unwrap();
    assert!(!status.success(), "{status}");
    assert_eq!(ledger(&budget)["tokensUsed"], PER_REPLY, "the one reply that came back");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_cannot_be_updated_does_not_hide_the_run() {
    let server = FakeServer::start(vec![
        Step::text(&finding_answer()),
        Step::delay(SLOW, Step::text(NO_REFUSAL)),
    ])
    .await;
    let (_d, repo, budget) = project(&server.base_url);
    let b = budget.to_str().unwrap().to_owned();
    let run = tokio::spawn(async move {
        cli(&repo, &["process", "--concurrency", "1", "--budget-file", &b]).await
    });
    received(&server, 2).await;
    fs::write(&budget, "not a budget").unwrap();
    let (code, s) = run.await.unwrap();
    assert!(s.contains("Processing complete."), "the run is reported: {s}");
    assert!(s.contains("Findings: 1"), "{s}");
    assert!(s.contains("Warning:") && s.contains(budget.to_str().unwrap()), "{s}");
    let spend = format!("({} tokens, $", 2 * PER_REPLY);
    assert!(s.contains(&spend) && s.contains(") is not in it"), "tokens and cost: {s}");
    assert_eq!(code, 1, "the file no longer shows what is left: {s}");
    assert_eq!(fs::read_to_string(&budget).unwrap(), "not a budget", "left alone");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_file_left_behind_blocks_nothing() {
    let server = FakeServer::start(vec![
        Step::text(&finding_answer()),
        Step::text(NO_REFUSAL),
        verdict(),
        Step::text(NO_REFUSAL),
    ])
    .await;
    let (_d, repo, budget) = project(&server.base_url);
    fs::create_dir_all(budget.parent().unwrap()).unwrap();
    // What a command killed while updating the file leaves.
    fs::write(format!("{}.lock", budget.display()), "").unwrap();
    let b = budget.to_str().unwrap();
    let t = std::time::Instant::now();
    let (code, s) = cli(&repo, &["process", "--concurrency", "1", "--budget-file", b]).await;
    assert_eq!(code, 0, "{s}");
    let (code, s) = cli(&repo, &["revalidate", "--concurrency", "1", "--budget-file", b]).await;
    assert_eq!(code, 0, "{s}");
    assert!(!s.contains("Warning:"), "{s}");
    assert_eq!(ledger(&budget)["tokensUsed"], 4 * PER_REPLY);
    assert!(t.elapsed() < Duration::from_secs(20), "no lock wait: {:?}", t.elapsed());
}
