// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! init, scan and process end to end against the fake model server, in
//! local mode: a tool call, the answer, the refusal check, the record.

use std::fs;

use assert_cmd::Command;
use isonomic_audit_testkit::fake_server::{FakeServer, Step};
use serde_json::{Value, json};

fn bin(cwd: &std::path::Path) -> Command {
    let mut c = Command::cargo_bin("isonomic-audit").unwrap();
    c.current_dir(cwd).env_remove("ISONOMIC_AUDIT_DATA_ROOT").env("NO_COLOR", "1");
    c
}

fn run(c: &mut Command) -> (i32, String) {
    let o = c.output().unwrap();
    let s = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    (o.status.code().unwrap_or(-1), s)
}

fn repo() -> (tempfile::TempDir, std::path::PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("my-app");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/a.ts"),
        "const q = \"SELECT * FROM users WHERE id = \" + req.query.id;\ndb.query(q);\n",
    )
    .unwrap();
    (d, repo)
}

fn configure(repo: &std::path::Path, base_url: &str) {
    let (code, s) = run(bin(repo).arg("init"));
    assert_eq!(code, 0, "{s}");
    let cfg = repo.join(".isonomic-audit/audit.toml");
    let mut text = fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "\n[ai]\nmode = \"local\"\nbaseUrl = \"{base_url}\"\nmodel = \"fake-model\"\n"
    ));
    fs::write(&cfg, text).unwrap();
    let (code, s) = run(bin(repo).arg("scan"));
    assert_eq!(code, 0, "{s}");
}

fn answer() -> Step {
    let finding = json!({
        "severity": "HIGH", "vulnSlug": "sql-injection", "title": "SQL built from req.query",
        "description": "req.query.id is concatenated into SQL", "lineNumbers": [1],
        "recommendation": "Bind parameters", "confidence": "high",
    });
    Step::text(&format!(
        "```json\n{}\n```",
        json!([{"filePath": "src/a.ts", "findings": [finding]}])
    ))
}

#[tokio::test(flavor = "multi_thread")]
async fn process_against_the_fake_server() {
    let (_d, repo) = repo();
    let server = FakeServer::start(vec![
        Step::tools(&[("c1", "read_file", json!({"path": "src/a.ts"}))]),
        answer(),
        Step::text("```json\n{\"refused\": false, \"skipped\": []}\n```"),
    ])
    .await;
    configure(&repo, &server.base_url);

    let r = repo.clone();
    let (code, s) =
        tokio::task::spawn_blocking(move || run(bin(&r).args(["process", "--concurrency", "1"])))
            .await
            .unwrap();
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Processing complete."), "{s}");
    assert!(s.contains("Findings: 1"), "{s}");
    assert!(s.contains("Lenses: all"), "a full run defaults to all lenses: {s}");
    assert!(s.contains("tool: read_file: src/a.ts"), "{s}");
    assert_eq!(server.remaining(), 0);

    let rec: Value = serde_json::from_str(
        &fs::read_to_string(repo.join(".isonomic-audit/data/my-app/files/src/a.ts.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(rec["status"], "analyzed");
    assert_eq!(rec["findings"][0]["title"], "SQL built from req.query");
    let h = &rec["analysisHistory"][0];
    assert_eq!(h["agentType"], "isonomic");
    assert_eq!(h["model"], "fake-model");
    assert_eq!(h["modelConfig"]["promptVersion"], "r1-895e0bc6.isonomic-9");
    assert_eq!(h["usage"]["inputTokens"], 300);

    // The tool result went back to the model, read from the real file.
    let reqs = server.requests();
    assert!(reqs[1].to_string().contains("req.query.id"), "{}", reqs[1]);

    // Nothing left: a second run claims nothing and exits clean.
    let r = repo.clone();
    let (code, s) = tokio::task::spawn_blocking(move || run(bin(&r).arg("process"))).await.unwrap();
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("No files to process"), "{s}");
}

#[tokio::test(flavor = "multi_thread")]
async fn quota_exhaustion_exits_1_and_returns_files_to_pending() {
    let (_d, repo) = repo();
    let server = FakeServer::start(vec![Step::quota()]).await;
    configure(&repo, &server.base_url);
    let r = repo.clone();
    let (code, s) = tokio::task::spawn_blocking(move || run(bin(&r).arg("process"))).await.unwrap();
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("quota exhausted"), "{s}");
    let rec: Value = serde_json::from_str(
        &fs::read_to_string(repo.join(".isonomic-audit/data/my-app/files/src/a.ts.json")).unwrap(),
    )
    .unwrap();
    // The batch that hit the quota is marked error, to be retried.
    assert_eq!(rec["status"], "error");
}

#[test]
fn rejects_bad_flags_before_any_model_call() {
    let (_d, repo) = repo();
    configure(&repo, "http://127.0.0.1:9");
    let (code, s) = run(bin(&repo).args(["process", "--reinvestigate", "0"]));
    assert_ne!(code, 0);
    assert!(s.contains("--reinvestigate value must be a positive integer"), "{s}");
    let (code, s) = run(bin(&repo).args(["process", "--thinking-level", "max"]));
    assert_ne!(code, 0);
    assert!(s.contains("--thinking-level must be one of"), "{s}");
    let (code, s) = run(bin(&repo).args(["process", "--max-duration", "soon"]));
    assert_ne!(code, 0);
    assert!(s.contains("--max-duration"), "{s}");
    let (code, s) = run(bin(&repo).args(["process", "--lenses", "some"]));
    assert_ne!(code, 0);
    assert!(s.contains("--lenses must be one of none, changed, all"), "{s}");
    let cfg = repo.join(".isonomic-audit/audit.toml");
    let text = fs::read_to_string(&cfg).unwrap();
    fs::write(&cfg, format!("{text}\n[process]\nlenses = \"every\"\n")).unwrap();
    let (code, s) = run(bin(&repo).arg("process"));
    assert_ne!(code, 0);
    assert!(s.contains("lenses"), "an unknown [process] lenses value is refused: {s}");
}

/// `[sol] chains` in `audit.toml` reaches the prompt: an L2 adds the L2
/// highlight to a Solidity batch; an unknown name is refused.
#[tokio::test(flavor = "multi_thread")]
async fn sol_chains_from_the_config_reach_the_prompt() {
    use isonomic_audit_core::chains::known_chains;
    let l2 = known_chains().iter().find(|c| c.l2).unwrap();
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("my-app");
    fs::create_dir_all(repo.join("src")).unwrap();
    let sale = "contract Sale {\n    address owner;\n    function f() external {\n        \
                require(tx.origin == owner);\n    }\n}\n";
    fs::write(repo.join("src/Sale.sol"), sale).unwrap();
    let server = FakeServer::start(vec![
        Step::text("```json\n[{\"filePath\": \"src/Sale.sol\", \"findings\": []}]\n```"),
        Step::text("```json\n{\"refused\": false, \"skipped\": []}\n```"),
    ])
    .await;
    configure(&repo, &server.base_url);
    let cfg = repo.join(".isonomic-audit/audit.toml");
    let text = fs::read_to_string(&cfg).unwrap();
    fs::write(&cfg, format!("{text}\n[sol]\nchains = [\"{}\"]\n", l2.name)).unwrap();
    let r = repo.clone();
    let (code, s) = tokio::task::spawn_blocking(move || {
        run(bin(&r).args(["process", "--lenses", "none", "--concurrency", "1"]))
    })
    .await
    .unwrap();
    assert_eq!(code, 0, "{s}");
    let first = server.requests().first().map(|r| r.to_string()).unwrap_or_else(|| s.clone());
    assert!(first.contains("### Solidity") && first.contains("### L2 deployment"), "{first}");

    fs::write(&cfg, format!("{text}\n[sol]\nchains = [\"nowhere\"]\n")).unwrap();
    let (code, s) = run(bin(&repo).args(["process", "--lenses", "none"]));
    assert_ne!(code, 0);
    assert!(s.contains("unknown chain"), "{s}");
}

/// C5's threat profiles reach the prompt: detected from the source through
/// the parsing worker, or named by `[sol] profiles`; an unknown name is
/// refused.
#[tokio::test(flavor = "multi_thread")]
async fn threat_profiles_reach_the_prompt() {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("my-app");
    fs::create_dir_all(repo.join("src")).unwrap();
    let pool = "contract Pool {\n    function borrow(uint256 a) external {}\n    function \
                repay(uint256 a) external {}\n}\n";
    fs::write(repo.join("src/Pool.sol"), pool).unwrap();
    let answer = "```json\n[{\"filePath\": \"src/Pool.sol\", \"findings\": []}]\n```";
    let steps = || {
        vec![Step::text(answer), Step::text("```json\n{\"refused\": false, \"skipped\": []}\n```")]
    };
    let server = FakeServer::start([steps(), steps()].concat()).await;
    configure(&repo, &server.base_url);
    let cfg = repo.join(".isonomic-audit/audit.toml");
    let text = fs::read_to_string(&cfg).unwrap();
    let process = |r: std::path::PathBuf| {
        tokio::task::spawn_blocking(move || {
            run(bin(&r).args(["process", "--lenses", "none", "--reinvestigate"]))
        })
    };
    let (code, s) = process(repo.clone()).await.unwrap();
    assert_eq!(code, 0, "{s}");
    let first = server.requests().first().map(|r| r.to_string()).unwrap_or_else(|| s.clone());
    assert!(first.contains("### Protocol threat profile: Lending / Borrowing"), "{first}");

    fs::write(&cfg, format!("{text}\n[sol]\nprofiles = [\"bridge\"]\n")).unwrap();
    let (code, s) = process(repo.clone()).await.unwrap();
    assert_eq!(code, 0, "{s}");
    let last = server.requests().get(2).map(|r| r.to_string()).unwrap_or_else(|| s.clone());
    assert!(last.contains("### Protocol threat profile: Bridge"), "{last}");
    assert!(!last.contains("Lending / Borrowing"), "the config replaces detection");

    fs::write(&cfg, format!("{text}\n[sol]\nprofiles = [\"nft\"]\n")).unwrap();
    let (code, s) = run(bin(&repo).args(["process", "--lenses", "none"]));
    assert_ne!(code, 0);
    assert!(s.contains("unknown profile"), "{s}");
}
