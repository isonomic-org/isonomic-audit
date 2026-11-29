// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! process then revalidate end to end against the fake model server, in
//! local mode: verdicts written, unresolved findings exit 1; then triage
//! and enrich.

use std::fs;

use assert_cmd::Command;
use isonomic_audit_testkit::fake_server::{FakeServer, Step};
use serde_json::{Value, json};

fn bin(cwd: &std::path::Path) -> Command {
    let mut c = Command::cargo_bin("isonomic-audit").unwrap();
    // These steps hold no variant pass: run as under CI, where they are
    // off by default (`variants.rs` tests them).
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

fn no_refusal() -> Step {
    Step::text("```json\n{\"refused\": false, \"skipped\": []}\n```")
}

fn verdicts(v: Value) -> Step {
    Step::text(&format!("```json\n{v}\n```"))
}

async fn cli(repo: &std::path::Path, args: &[&str]) -> (i32, String) {
    let (r, a): (std::path::PathBuf, Vec<String>) =
        (repo.to_path_buf(), args.iter().map(|s| s.to_string()).collect());
    tokio::task::spawn_blocking(move || run(bin(&r).args(&a))).await.unwrap()
}

fn record(repo: &std::path::Path) -> Value {
    serde_json::from_str(
        &fs::read_to_string(repo.join(".isonomic-audit/data/my-app/files/src/a.ts.json")).unwrap(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn process_then_revalidate() {
    let (_d, repo) = repo();
    let server = FakeServer::start(vec![
        answer(),
        no_refusal(),
        verdicts(json!([{"findingId": "F1", "verdict": "true-positive", "reasoning": "reachable from the query string", "adjustedSeverity": "CRITICAL"}])),
        no_refusal(),
    ])
    .await;
    configure(&repo, &server.base_url);
    let (code, s) = cli(&repo, &["process", "--concurrency", "1"]).await;
    assert_eq!(code, 0, "{s}");
    let (code, s) = cli(&repo, &["revalidate", "--concurrency", "1"]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Revalidation complete."), "{s}");
    assert!(s.contains("TP: 1"), "{s}");
    assert!(s.contains("Persisted 1/1 requested verdicts"), "{s}");
    assert_eq!(server.remaining(), 0);

    let rec = record(&repo);
    let f = &rec["findings"][0];
    assert_eq!(f["revalidation"]["verdict"], "true-positive");
    assert_eq!(f["revalidation"]["model"], "fake-model");
    assert_eq!(f["severity"], "CRITICAL");
    let h = rec["analysisHistory"].as_array().unwrap();
    assert_eq!(h.len(), 2);
    assert_eq!(h[1]["phase"], "revalidate");
    let prompt = server.requests()[2]["messages"][0]["content"].to_string();
    assert!(prompt.contains("### Finding: SQL built from req.query"), "{prompt}");

    // Nothing left to check.
    let (code, s) = cli(&repo, &["revalidate"]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("No findings to revalidate"), "{s}");
    assert!(s.contains("--force"), "{s}");
}

#[tokio::test(flavor = "multi_thread")]
async fn unresolved_findings_exit_1() {
    let (_d, repo) = repo();
    let bogus = || {
        verdicts(json!([
            {"findingId": "F8", "verdict": "true-positive", "reasoning": "x"},
            {"findingId": "F9", "verdict": "false-positive", "reasoning": "y"}
        ]))
    };
    let server = FakeServer::start(vec![
        answer(),
        no_refusal(),
        // Initial invocation: unmatched, one id-repair turn returns nothing.
        bogus(),
        verdicts(json!([])),
        no_refusal(),
        // The per-file retry: the same again.
        bogus(),
        verdicts(json!([])),
        no_refusal(),
    ])
    .await;
    configure(&repo, &server.base_url);
    let (code, s) = cli(&repo, &["process", "--concurrency", "1"]).await;
    assert_eq!(code, 0, "{s}");
    let (code, s) = cli(&repo, &["revalidate", "--concurrency", "1"]).await;
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("1 finding(s) did not receive a verdict"), "{s}");
    assert!(s.contains("src/a.ts finding_"), "{s}");
    assert_eq!(server.remaining(), 0);
    assert!(record(&repo)["findings"][0].get("revalidation").is_none());
    let dir = repo.join(".isonomic-audit/data/my-app/revalidation");
    let run = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
    assert_eq!(fs::read_dir(run).unwrap().count(), 2);
}

#[test]
fn rejects_a_bad_severity() {
    let (_d, repo) = repo();
    configure(&repo, "http://127.0.0.1:9");
    let (code, s) = run(bin(&repo).args(["revalidate", "--min-severity", "SEVERE"]));
    assert_ne!(code, 0);
    assert!(s.contains("--min-severity must be one of"), "{s}");
}

#[tokio::test(flavor = "multi_thread")]
async fn process_then_triage() {
    let (_d, repo) = repo();
    let server = FakeServer::start(vec![
        answer(),
        no_refusal(),
        verdicts(json!([{"title": "SQL built from req.query", "priority": "P0",
            "exploitability": "trivial", "impact": "critical", "reasoning": "one request"}])),
    ])
    .await;
    configure(&repo, &server.base_url);
    let (code, s) = cli(&repo, &["process", "--concurrency", "1"]).await;
    assert_eq!(code, 0, "{s}");
    let (code, s) = cli(&repo, &["triage", "--severity", "HIGH"]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("P0: 1"), "{s}");
    assert_eq!(record(&repo)["findings"][0]["triage"]["priority"], "P0");
    let (code, s) = cli(&repo, &["triage", "--severity", "SEVERE"]).await;
    assert_ne!(code, 0);
    assert!(s.contains("--severity must be one of"), "{s}");
}

fn git(repo: &std::path::Path, args: &[&str]) {
    let ok = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "user.name=Alice", "-c", "user.email=alice@example.invalid"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn process_enriches_then_enrich_adds_codeowners() {
    let (_d, repo) = repo();
    fs::write(repo.join("CODEOWNERS"), "/src/ @org/app-sec\n").unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "src/a.ts", "CODEOWNERS"]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    let server = FakeServer::start(vec![answer(), no_refusal()]).await;
    configure(&repo, &server.base_url);
    let (code, s) = cli(&repo, &["process", "--concurrency", "1"]).await;
    assert_eq!(code, 0, "{s}");
    // process records history per file, as R1 does.
    let g = &record(&repo)["gitInfo"];
    assert_eq!(g["recentCommitters"][0]["email"], "alice@example.invalid");
    assert!(g.get("ownership").is_none());

    let (code, s) = cli(&repo, &["enrich"]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("No files to enrich"), "{s}");
    let (code, s) = cli(&repo, &["enrich", "--force", "--min-severity", "HIGH"]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("[1/1] src/a.ts — 1 committer(s), 0 owner(s)"), "{s}");
    assert!(s.contains("Enriched 1 files with git history + CODEOWNERS"), "{s}");
    let g = &record(&repo)["gitInfo"];
    assert_eq!(g["ownership"]["escalationTeams"][0]["slug"], "app-sec");
    assert_eq!(g["ownership"]["approvers"][0]["pattern"], "/src/");
}

/// `--fail-on`: a confirmed finding at or above the severity exits 1, a
/// false positive does not, and a lower one does not. `--public` keeps the
/// path and the title out of the log.
#[tokio::test(flavor = "multi_thread")]
async fn fail_on_counts_standing_findings() {
    for (verdict, fail_on, want) in [
        ("true-positive", "HIGH", 1),
        ("false-positive", "HIGH", 0),
        ("true-positive", "CRITICAL", 0),
    ] {
        let (_d, repo) = repo();
        let server = FakeServer::start(vec![
            answer(),
            no_refusal(),
            verdicts(json!([{"findingId": "F1", "verdict": verdict, "reasoning": "checked"}])),
            no_refusal(),
        ])
        .await;
        configure(&repo, &server.base_url);
        let (code, s) = cli(&repo, &["process", "--concurrency", "1"]).await;
        assert_eq!(code, 0, "{s}");
        let (code, s) =
            cli(&repo, &["revalidate", "--concurrency", "1", "--fail-on", fail_on, "--public"])
                .await;
        assert_eq!(code, want, "{verdict} {fail_on}: {s}");
        if want == 1 {
            assert!(s.contains("1 finding(s) at or above HIGH still standing"), "{s}");
        } else {
            assert!(s.contains("No standing findings at or above"), "{s}");
        }
        assert!(!s.contains("src/a.ts"), "{s}");
        assert!(!s.contains("SQL built"), "{s}");
    }
    let (_d, repo) = repo();
    let (code, s) = cli(&repo, &["revalidate", "--fail-on", "SEVERE"]).await;
    assert_ne!(code, 0);
    assert!(s.contains("--fail-on must be one of"), "{s}");
}

/// `--max-tokens`: the first invocation crosses the cap, the run stops and
/// exits 1 with the verdicts it has.
#[tokio::test(flavor = "multi_thread")]
async fn token_budget_stops_revalidation() {
    let (_d, repo) = repo();
    let server = FakeServer::start(vec![
        answer(),
        no_refusal(),
        verdicts(json!([{"findingId": "F1", "verdict": "true-positive", "reasoning": "checked"}])),
        no_refusal(),
    ])
    .await;
    configure(&repo, &server.base_url);
    let (code, s) = cli(&repo, &["process", "--concurrency", "1"]).await;
    assert_eq!(code, 0, "{s}");
    let (code, s) = cli(&repo, &["revalidate", "--concurrency", "1", "--max-tokens", "50"]).await;
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("Token limit 50 reached"), "{s}");
    assert_eq!(record(&repo)["findings"][0]["revalidation"]["verdict"], "true-positive");
}
