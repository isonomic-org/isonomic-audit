// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `revalidate --max-variant-passes` and its default against the fake
//! model server: after a full `process` run, a confirmed finding gets a
//! variant pass unless `CI` or `GITHUB_ACTIONS` is set; the flag wins.

use std::fs;

use assert_cmd::Command;
use isonomic_audit_testkit::fake_server::{FakeServer, Step};
use serde_json::json;

fn bin(cwd: &std::path::Path, env: &[(&str, &str)]) -> Command {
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

async fn cli(repo: &std::path::Path, args: &[&str], env: &[(&str, &str)]) -> (i32, String) {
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

fn text(v: serde_json::Value) -> Step {
    Step::text(&format!("```json\n{v}\n```"))
}

/// Init, scan and a full `process` run that reports one finding, then the
/// steps `revalidate` may take: a verdict and a variant pass with nothing.
async fn audited(base: &tempfile::TempDir) -> (std::path::PathBuf, FakeServer) {
    let repo = base.path().join("my-app");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/a.ts"), "const q = \"SELECT \" + req.query.id;\ndb.query(q);\n")
        .unwrap();
    let finding = json!({"severity": "HIGH", "vulnSlug": "sql-injection", "title": "SQL from input",
        "description": "d", "lineNumbers": [1], "recommendation": "r", "confidence": "high"});
    let none = || text(json!({"refused": false, "skipped": []}));
    let server = FakeServer::start(vec![
        text(json!([{"filePath": "src/a.ts", "findings": [finding]}])),
        none(),
        text(json!([{"findingId": "F1", "verdict": "true-positive", "reasoning": "reachable"}])),
        none(),
        text(json!([{"filePath": "src/a.ts", "findings": []}])),
        none(),
    ])
    .await;
    assert_eq!(cli(&repo, &["init"], &[]).await.0, 0);
    let cfg = repo.join(".isonomic-audit/audit.toml");
    let mut t = fs::read_to_string(&cfg).unwrap();
    t.push_str(&format!(
        "\n[ai]\nmode = \"local\"\nbaseUrl = \"{}\"\nmodel = \"fake-model\"\n",
        server.base_url
    ));
    fs::write(&cfg, t).unwrap();
    assert_eq!(cli(&repo, &["scan"], &[]).await.0, 0);
    let (code, s) = cli(&repo, &["process", "--concurrency", "1"], &[]).await;
    assert_eq!(code, 0, "{s}");
    (repo, server)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hand_run_gets_a_variant_pass_by_default() {
    let d = tempfile::tempdir().unwrap();
    let (repo, server) = audited(&d).await;
    let (code, s) = cli(&repo, &["revalidate", "--concurrency", "1"], &[]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Variant passes: 1 (0 variant finding(s))"), "{s}");
    assert_eq!(server.remaining(), 0);
    let prompt = server.requests()[4]["messages"][0]["content"].to_string();
    assert!(prompt.contains("## Variant analysis"), "{prompt}");
}

#[tokio::test(flavor = "multi_thread")]
async fn ci_turns_the_default_off_and_the_flag_wins() {
    for env in [("CI", "true"), ("GITHUB_ACTIONS", "true")] {
        let d = tempfile::tempdir().unwrap();
        let (repo, server) = audited(&d).await;
        let (code, s) = cli(&repo, &["revalidate", "--concurrency", "1"], &[env]).await;
        assert_eq!(code, 0, "{s}");
        assert!(!s.contains("Variant passes"), "{s}");
        assert_eq!(server.remaining(), 2, "no variant pass under {}", env.0);
    }
    let d = tempfile::tempdir().unwrap();
    let (repo, server) = audited(&d).await;
    let args = ["revalidate", "--concurrency", "1", "--max-variant-passes", "1"];
    let (code, s) = cli(&repo, &args, &[("CI", "true")]).await;
    assert_eq!(code, 0, "{s}");
    assert!(s.contains("Variant passes: 1"), "{s}");
    assert_eq!(server.remaining(), 0);

    let d = tempfile::tempdir().unwrap();
    let (repo, server) = audited(&d).await;
    let args = ["revalidate", "--concurrency", "1", "--max-variant-passes", "0"];
    let (code, s) = cli(&repo, &args, &[]).await;
    assert_eq!(code, 0, "{s}");
    assert!(!s.contains("Variant passes"), "{s}");
    assert_eq!(server.remaining(), 2);
}
