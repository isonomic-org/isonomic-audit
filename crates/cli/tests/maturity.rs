// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `report --maturity` end to end against the fake model server: refused
//! for a project not tagged Solidity and under CI unless `--allow-ci`; a
//! pass with a tool turn writes `maturity.md` and `maturity.json`; the
//! token budget winds the pass down to its final answer; the duration
//! limit stops it and the facts are still written, with exit 1.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use assert_cmd::Command;
use isonomic_audit_testkit::fake_server::{FakeServer, Step};
use serde_json::{Value, json};

const VAULT: &str =
    "pragma solidity ^0.8.20;\n\ncontract Vault {\n    function deposit() external payable {}\n}\n";

fn bin(cwd: &Path, env: &[(&str, &str)]) -> Command {
    let mut c = Command::cargo_bin("isonomic-audit").unwrap();
    c.current_dir(cwd)
        .env_remove("ISONOMIC_AUDIT_DATA_ROOT")
        .env_remove("CI")
        .env_remove("GITHUB_ACTIONS")
        .env("NO_COLOR", "1");
    for (k, v) in env {
        c.env(k, v);
    }
    c
}

async fn cli(repo: &Path, args: &[&str], env: &[(&str, &str)]) -> (i32, String) {
    let mut c = bin(repo, env);
    c.args(args);
    tokio::task::spawn_blocking(move || {
        let o = c.output().unwrap();
        let s =
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        (o.status.code().unwrap_or(-1), s)
    })
    .await
    .unwrap()
}

fn answer() -> Step {
    let ids = [
        "arithmetic",
        "auditing",
        "access-controls",
        "complexity",
        "decentralization",
        "documentation",
        "transaction-ordering",
        "low-level",
        "testing",
    ];
    let cats: Vec<Value> = ids
        .iter()
        .map(|id| {
            json!({"id": id, "rating": "moderate", "justification": "j",
            "evidence": ["src/Vault.sol:4"], "gaps": []})
        })
        .collect();
    Step::text(&format!("```json\n{}\n```", json!({"summary": "s", "categories": cats})))
}

/// Init and scan a repository with `file`, pointed at a fake server.
async fn project(
    base: &tempfile::TempDir,
    file: (&str, &str),
    steps: Vec<Step>,
) -> (PathBuf, FakeServer) {
    let repo = base.path().join("vault");
    let p = repo.join(file.0);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, file.1).unwrap();
    let server = FakeServer::start(steps).await;
    assert_eq!(cli(&repo, &["init"], &[]).await.0, 0);
    let cfg = repo.join(".isonomic-audit/audit.toml");
    let mut t = fs::read_to_string(&cfg).unwrap();
    t.push_str(&format!(
        "\n[ai]\nmode = \"local\"\nbaseUrl = \"{}\"\nmodel = \"fake-model\"\n",
        server.base_url
    ));
    fs::write(&cfg, t).unwrap();
    let (code, s) = cli(&repo, &["scan"], &[]).await;
    assert_eq!(code, 0, "{s}");
    (repo, server)
}

fn reports(repo: &Path) -> PathBuf {
    repo.join(".isonomic-audit/data/vault/reports")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_project_not_tagged_solidity_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let (repo, server) = project(&d, ("src/a.ts", "export const a = 1;\n"), vec![answer()]).await;
    let (code, s) = cli(&repo, &["report", "--maturity"], &[]).await;
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("report --maturity is for Solidity projects"), "{s}");
    assert!(server.requests().is_empty());
    assert!(!reports(&repo).join("maturity.md").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn ci_is_refused_unless_allowed() {
    let d = tempfile::tempdir().unwrap();
    let (repo, server) = project(&d, ("src/Vault.sol", VAULT), vec![answer()]).await;
    for env in [("CI", "true"), ("GITHUB_ACTIONS", "true")] {
        let (code, s) = cli(&repo, &["report", "--maturity"], &[env]).await;
        assert_eq!(code, 1, "{s}");
        assert!(s.contains("Pass --allow-ci"), "{s}");
    }
    assert!(server.requests().is_empty());
    let (code, s) = cli(&repo, &["report", "--maturity", "--allow-ci"], &[("CI", "1")]).await;
    assert_eq!(code, 0, "{s}");
    assert_eq!(server.remaining(), 0);
    // The plain report is not gated, and the maturity flags need --maturity.
    let (code, s) = cli(&repo, &["report"], &[("CI", "true")]).await;
    assert_eq!(code, 0, "{s}");
    let (code, s) = cli(&repo, &["report", "--allow-ci"], &[]).await;
    assert_eq!(code, 2, "{s}");
    let (code, s) = cli(&repo, &["report", "--maturity", "--run-id", "x"], &[]).await;
    assert_eq!(code, 2, "{s}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pass_with_a_tool_turn_writes_both_documents() {
    let d = tempfile::tempdir().unwrap();
    let steps = vec![Step::tools(&[("c1", "sol_entry_points", json!({"path": "src"}))]), answer()];
    let (repo, server) = project(&d, ("src/Vault.sol", VAULT), steps).await;
    let (code, s) = cli(&repo, &["report", "--maturity"], &[]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Overall: 2.0 / 4.0 (9 of 9 rated)"), "{s}");
    let req = server.requests();
    assert_eq!(req.len(), 2);
    let prompt = req[0]["messages"][0]["content"].to_string();
    assert!(prompt.contains("src/Vault.sol:4: Vault.deposit() external payable"), "{prompt}");
    let tool = req[1]["messages"].to_string();
    assert!(tool.contains("1 entry point(s) in 1 of 1 .sol file(s)"), "{tool}");
    let md = fs::read_to_string(reports(&repo).join("maturity.md")).unwrap();
    assert!(md.contains("| Arithmetic | Moderate (2/4) | j |"), "{md}");
    let v: Value =
        serde_json::from_str(&fs::read_to_string(reports(&repo).join("maturity.json")).unwrap())
            .unwrap();
    assert_eq!(v["pass"]["status"], "rated");
    assert_eq!(v["pass"]["turns"], 2);
    assert_eq!(v["pass"]["inputTokens"], 200);
    assert_eq!(v["facts"]["entryPoints"]["total"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_token_budget_winds_the_pass_down_to_its_answer() {
    let d = tempfile::tempdir().unwrap();
    let steps = vec![Step::tools(&[("c1", "list_dir", json!({"path": ""}))]), answer()];
    let (repo, server) = project(&d, ("src/Vault.sol", VAULT), steps).await;
    let (code, s) = cli(&repo, &["report", "--maturity", "--max-tokens", "100"], &[]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("The pass reached its token budget"), "{s}");
    let req = server.requests();
    assert_eq!(req.len(), 2, "one tool turn, then the final-answer ask");
    assert_eq!(req[1]["tool_choice"], "none");
    let v: Value =
        serde_json::from_str(&fs::read_to_string(reports(&repo).join("maturity.json")).unwrap())
            .unwrap();
    assert_eq!(v["pass"]["limit"], "token budget");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_duration_limit_stops_the_pass_and_the_facts_are_written() {
    let d = tempfile::tempdir().unwrap();
    let steps = vec![Step::delay(Duration::from_secs(20), answer())];
    let (repo, _server) = project(&d, ("src/Vault.sol", VAULT), steps).await;
    let (code, s) = cli(&repo, &["report", "--maturity", "--max-duration", "1"], &[]).await;
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("No ratings (stopped): Duration limit 1s reached"), "{s}");
    let md = fs::read_to_string(reports(&repo).join("maturity.md")).unwrap();
    assert!(md.contains("Entry points: 1 in 1 of 1 Solidity file(s)"), "{md}");
    assert!(md.contains("| Arithmetic | Not rated | |"), "{md}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cost_limit_the_api_cannot_price_is_reported() {
    let d = tempfile::tempdir().unwrap();
    let (repo, _server) = project(&d, ("src/Vault.sol", VAULT), vec![answer()]).await;
    let (code, s) = cli(&repo, &["report", "--maturity", "--max-cost-usd", "1"], &[]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("the cost limit cannot be enforced"), "the pass warns: {s}");
    assert!(s.contains("the cost limit could not be enforced"), "the summary says so: {s}");
    let md = fs::read_to_string(reports(&repo).join("maturity.md")).unwrap();
    assert!(md.contains("so the cost limit could not be enforced"), "{md}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_two_documents_are_replaced_together_or_not_at_all() {
    let d = tempfile::tempdir().unwrap();
    let (repo, _server) = project(&d, ("src/Vault.sol", VAULT), vec![answer()]).await;
    // A directory where the JSON goes: its rename fails, after both
    // temporary files are written.
    fs::create_dir_all(reports(&repo).join("maturity.json/x")).unwrap();
    let (code, s) = cli(&repo, &["report", "--maturity"], &[]).await;
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("neither report was replaced"), "{s}");
    assert!(!reports(&repo).join("maturity.md").exists(), "no Markdown without its JSON");
    let left: Vec<_> =
        fs::read_dir(reports(&repo)).unwrap().flatten().map(|e| e.file_name()).collect();
    assert_eq!(left, ["maturity.json"], "no temporary file left");
}
