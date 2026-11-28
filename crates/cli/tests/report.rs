// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! report, export and metrics end to end after a process run against the
//! fake model server.

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use isonomic_audit_testkit::fake_server::{FakeServer, Step};
use serde_json::{Value, json};

fn bin(cwd: &Path) -> Command {
    let mut c = Command::cargo_bin("isonomic-audit").unwrap();
    c.current_dir(cwd).env_remove("ISONOMIC_AUDIT_DATA_ROOT").env("NO_COLOR", "1");
    c
}

fn run(c: &mut Command) -> (i32, String, String) {
    let o = c.output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    (o.status.code().unwrap_or(-1), out, String::from_utf8_lossy(&o.stderr).into_owned())
}

async fn cli(repo: &Path, args: &[&str]) -> (i32, String, String) {
    let (r, a): (PathBuf, Vec<String>) =
        (repo.to_path_buf(), args.iter().map(|s| s.to_string()).collect());
    tokio::task::spawn_blocking(move || run(bin(&r).args(&a))).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn report_export_metrics_after_process() {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("my-app");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/a.ts"),
        "const q = \"SELECT * FROM users WHERE id = \" + req.query.id;\ndb.query(q);\n",
    )
    .unwrap();
    let finding = json!({"severity": "HIGH", "vulnSlug": "sql-injection", "title": "SQL built from req.query",
        "description": "req.query.id is concatenated into SQL", "lineNumbers": [1, 2],
        "recommendation": "Bind parameters", "confidence": "high"});
    let server = FakeServer::start(vec![
        Step::text(&format!(
            "```json\n{}\n```",
            json!([{"filePath": "src/a.ts", "findings": [finding]}])
        )),
        Step::text("```json\n{\"refused\": false, \"skipped\": []}\n```"),
    ])
    .await;
    let (code, _, s) = run(bin(&repo).arg("init"));
    assert_eq!(code, 0, "{s}");
    let cfg = repo.join(".isonomic-audit/audit.toml");
    let mut text = fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!(
        "\n[ai]\nmode = \"local\"\nbaseUrl = \"{}\"\nmodel = \"fake-model\"\n",
        server.base_url
    ));
    fs::write(&cfg, text).unwrap();
    assert_eq!(cli(&repo, &["scan"]).await.0, 0);
    let (code, _, s) = cli(&repo, &["process", "--concurrency", "1"]).await;
    assert_eq!(code, 0, "{s}");

    let (code, _, s) = cli(&repo, &["report"]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Vulnerability scan report — my-app"), "{s}");
    assert!(s.contains("  • SQL built from req.query\n    src/a.ts:1"), "{s}");
    let reports = repo.join(".isonomic-audit/data/my-app/reports");
    let rj: Value =
        serde_json::from_str(&fs::read_to_string(reports.join("report.json")).unwrap()).unwrap();
    assert_eq!(rj["summary"]["high"], 1);
    assert!(fs::read_to_string(reports.join("report.md")).unwrap().contains("## HIGH (1)"));

    let (code, out, s) = cli(&repo, &["export"]).await;
    assert_eq!(code, 0, "{s}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v[0]["title"], "[HIGH] SQL built from req.query");
    assert_eq!(v[0]["metadata"]["lineNumbers"], json!([1, 2]));
    assert!(s.contains("[my-app] 1 finding(s)"), "{s}");

    let (code, out, _) = cli(&repo, &["export", "--format", "sarif"]).await;
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["runs"][0]["results"][0]["ruleId"], "sql-injection");

    let (code, _, s) = cli(&repo, &["export", "--format", "md-dir", "--out", "issues"]).await;
    assert_eq!(code, 0, "{s}");
    let high: Vec<_> = fs::read_dir(repo.join("issues/HIGH")).unwrap().collect();
    assert_eq!(high.len(), 1);
    let (code, _, s) = cli(&repo, &["export", "--format", "md-dir"]).await;
    assert_ne!(code, 0);
    assert!(s.contains("--format md-dir requires --out <dir>"), "{s}");
    let (code, _, s) = cli(&repo, &["export", "--format", "csv"]).await;
    assert_ne!(code, 0);
    assert!(s.contains("--format must be"), "{s}");

    let (code, _, s) = cli(&repo, &["metrics"]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Vulnerability Metrics") && s.contains("│ my-app"), "{s}");
    assert!(s.contains("fake-model"), "{s}");
}
