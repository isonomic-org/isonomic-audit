// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! init, scan and status end to end.

use std::fs;

use assert_cmd::Command;

fn bin(cwd: &std::path::Path) -> Command {
    let mut c = Command::cargo_bin("isonomic-audit").unwrap();
    c.current_dir(cwd).env_remove("ISONOMIC_AUDIT_DATA_ROOT").env("NO_COLOR", "1");
    c
}

fn out(c: &mut Command) -> String {
    let o = c.output().unwrap();
    let s = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{s}");
    s
}

#[test]
fn init_scan_status() {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("my-app");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("package.json"), r#"{"dependencies":{"express":"^4"}}"#).unwrap();
    fs::write(
        repo.join("src/a.ts"),
        "const q = \"SELECT * FROM users WHERE id = \" + req.query.id;\n",
    )
    .unwrap();

    let s = out(bin(&repo).arg("init"));
    assert!(s.contains("Registered my-app"), "{s}");
    let cfg = fs::read_to_string(repo.join(".isonomic-audit/audit.toml")).unwrap();
    assert!(cfg.contains("[[projects]]\nid = \"my-app\"\nroot = \"..\"\n"), "{cfg}");
    assert!(repo.join(".isonomic-audit/data/my-app/project.json").is_file());
    assert!(repo.join(".isonomic-audit/data/my-app/INFO.md").is_file());
    assert!(repo.join(".isonomic-audit/matchers").is_dir());
    for sub in ["files", "runs", "reports", "setup"] {
        assert!(repo.join(".isonomic-audit/data/my-app").join(sub).is_dir(), "{sub}");
    }
    let ignore = fs::read_to_string(repo.join(".isonomic-audit/.gitignore")).unwrap();
    assert!(ignore.contains("data/*/project.json\n"), "{ignore}");

    let again = bin(&repo).arg("init").output().unwrap();
    assert!(!again.status.success(), "second init refuses without --force");

    // A project matcher runs beside the built-ins.
    fs::write(
        repo.join(".isonomic-audit/matchers/queue.toml"),
        r#"version = 1
slug = "local-queue-consumer"
description = "Queue consumers"
noiseTier = "noisy"
filePatterns = ["src/**/*.ts"]
patterns = [{ source = 'SELECT \*', label = "select" }]
examples = ["SELECT * FROM t"]
closesSurfaceIds = ["queue-consumers"]
"#,
    )
    .unwrap();

    let s = out(bin(&repo).arg("scan"));
    assert!(s.contains("Scanning") && s.contains("Scan complete"), "{s}");
    assert!(s.contains("express"), "detected tech: {s}");
    assert!(s.contains("local-queue-consumer"), "project matcher fired: {s}");
    assert!(s.contains("src/a.ts"), "{s}");
    let rec =
        fs::read_to_string(repo.join(".isonomic-audit/data/my-app/files/src/a.ts.json")).unwrap();
    assert!(rec.contains("\"vulnSlug\": \"local-queue-consumer\""), "{rec}");

    let s = out(bin(&repo).arg("status"));
    assert!(s.contains("Project: my-app") && s.contains("Files tracked: 1"), "{s}");
    assert!(s.contains("Recent runs (1 total)") && s.contains(" scan done "), "{s}");

    let s = out(bin(&repo).args(["scan", "--matchers", "local-queue-consumer"]));
    assert!(s.contains("Filtered matchers: local-queue-consumer"), "{s}");
}

#[test]
fn errors_exit_non_zero() {
    let d = tempfile::tempdir().unwrap();
    let o = bin(d.path()).arg("scan").output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("no projects found"));
    let o = bin(d.path()).args(["scan", "--project-id", "../x"]).output().unwrap();
    assert!(!o.status.success());
}
