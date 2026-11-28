// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The revalidation prompts against R1's own output at the pin
//! (`fixtures/revalidate-samples/`, written by
//! `cargo xtask prompts`): the prompt, the expected list, the JSON repair
//! turn and the first id-repair turn. Then the git history section, which
//! the samples leave out.

use std::fs;
use std::path::Path;
use std::process::Command;

use isonomic_audit_agent::parse::parse_revalidate_verdicts;
use isonomic_audit_agent::prompt::{
    build_revalidate_prompt, id_repair_prompt, revalidate_json_repair_prompt,
};
use isonomic_audit_agent::reconcile::reconcile;
use isonomic_audit_agent::tools::{Caps, ToolBox};
use isonomic_audit_core::types::FileRecord;
use serde_json::Value;

const CASES: [&str; 4] = [
    include_str!("fixtures/revalidate-samples/one-file.json"),
    include_str!("fixtures/revalidate-samples/two-files-info.json"),
    include_str!("fixtures/revalidate-samples/skips-revalidated.json"),
    include_str!("fixtures/revalidate-samples/force.json"),
];

fn cases() -> Vec<Value> {
    CASES.iter().map(|c| serde_json::from_str(c).unwrap()).collect()
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_else(|| panic!("{k}")).to_owned()
}

#[test]
fn matches_r1_samples() {
    let cases = cases();
    assert_eq!(cases.len(), 4);
    for c in &cases {
        let name = s(c, "name");
        let batch: Vec<FileRecord> = serde_json::from_value(c["batch"].clone()).unwrap();
        let force = c["force"].as_bool().unwrap();
        let built = build_revalidate_prompt(&batch, None, &s(c, "projectInfo"), force, None);
        assert_eq!(built.prompt, s(c, "prompt"), "{name}: prompt");

        let want = c["expected"].as_array().unwrap();
        assert_eq!(built.expected.len(), want.len(), "{name}: expected");
        for (e, w) in built.expected.iter().zip(want) {
            assert_eq!(e.finding_id, s(w, "findingId"), "{name}");
            assert_eq!(e.file_path, s(w, "filePath"), "{name}");
            assert_eq!(e.title, s(w, "title"), "{name}");
            assert_eq!(e.alias, s(w, "alias"), "{name}");
        }

        assert_eq!(revalidate_json_repair_prompt(&built.expected), s(c, "jsonRepair"), "{name}");

        // The loop's first turn: reconcile, and ask only when a finding
        // is still missing.
        let verdicts = parse_revalidate_verdicts(&c["idRepairVerdicts"].to_string()).unwrap();
        let rec = reconcile(&built.expected, &verdicts);
        let got = if rec.missing.is_empty() {
            String::new()
        } else {
            let unmatched: Vec<_> = rec.unknown.iter().chain(&rec.ambiguous).cloned().collect();
            id_repair_prompt(rec.matches.len(), &rec.missing, &unmatched)
        };
        assert_eq!(got, s(c, "idRepair"), "{name}: id repair");
    }
}

#[test]
fn empty_expected_has_no_id_list() {
    let p = revalidate_json_repair_prompt(&[]);
    assert!(!p.contains("Return exactly one verdict for every Finding ID"));
    assert!(p.contains("```\n\n`verdict` must be one of"));
}

fn git(root: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

#[test]
fn includes_recent_git_history() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/a.ts"), "x\n").unwrap();
    fs::write(root.join("src/b.ts"), "y\n").unwrap();
    git(root, &["init", "-q"]);
    git(root, &["add", "src/a.ts"]);
    git(root, &["commit", "-q", "-m", "add the handler"]);

    let cases = cases();
    let mut batch: Vec<FileRecord> = serde_json::from_value(cases[0]["batch"].clone()).unwrap();
    let mut b = batch[0].clone();
    b.file_path = "src/b.ts".to_owned();
    for f in &mut b.findings {
        f.finding_id = None;
    }
    batch.push(b);
    let tools = ToolBox::new(root, Caps::default()).unwrap();
    let built = build_revalidate_prompt(&batch, Some(&tools), "", false, None);
    let a = built.prompt.find("## File: src/a.ts").unwrap();
    let b = built.prompt.find("## File: src/b.ts").unwrap();
    let section_a = &built.prompt[a..b];
    assert!(section_a.contains("\n**Recent git history:**\n```\n"), "{section_a}");
    assert!(section_a.contains(" add the handler\n```\n"), "{section_a}");
    // An untracked file has no history and no section.
    assert!(!built.prompt[b..].contains("Recent git history"));
    assert_eq!(built.expected.len(), 2);
}
