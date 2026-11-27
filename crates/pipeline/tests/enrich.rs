// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Enrich over a real git checkout: the committer index, selection
//! (findings, filter, force, min severity), CODEOWNERS ownership, kept
//! ownership, R1's progress lines, and the per-file hook.

mod common;

use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use common::{Fixture, setup};
use isonomic_audit_core::clock::SystemClock;
use isonomic_audit_core::types::{FileStatus, Finding};
use isonomic_audit_pipeline::enrich::{EnrichProgress, build_git_committer_index};
use isonomic_audit_pipeline::{CodeOwners, EnrichOptions, enrich, enrich_file_record};
use serde_json::json;

fn git(root: &Path, who: &str, args: &[&str]) {
    let email = format!("{who}@example.invalid");
    let ok = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", &format!("user.name={who}"), "-c", &format!("user.email={email}")])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", who)
        .env("GIT_AUTHOR_EMAIL", &email)
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

fn commit(root: &Path, who: &str, file: &str, body: &str) {
    std::fs::write(root.join(file), body).unwrap();
    git(root, who, &["add", file]);
    git(root, who, &["commit", "-q", "-m", &format!("{who} edits {file}")]);
}

fn finding(sev: &str) -> Finding {
    serde_json::from_value(json!({"severity": sev, "vulnSlug": "xss", "title": "t",
        "description": "d", "lineNumbers": [1], "recommendation": "r", "confidence": "medium"}))
    .unwrap()
}

fn add(fx: &Fixture, path: &str, sevs: &[&str]) {
    let mut r = fx.pending(path);
    r.status = FileStatus::Analyzed;
    r.findings = sevs.iter().map(|s| finding(s)).collect();
    fx.write(&r);
}

/// a.ts: alice, bob, alice; b.ts: bob; c.ts: no findings; src/d.ts: carol.
fn repo() -> Fixture {
    let fx = setup(&["a.ts", "b.ts", "c.ts", "src/d.ts"]);
    let t = &fx.target;
    git(t, "x", &["init", "-q"]);
    commit(t, "alice", "a.ts", "1\n");
    commit(t, "bob", "a.ts", "2\n");
    commit(t, "alice", "a.ts", "3\n");
    commit(t, "bob", "b.ts", "1\n");
    commit(t, "carol", "src/d.ts", "1\n");
    add(&fx, "a.ts", &["MEDIUM"]);
    add(&fx, "b.ts", &["HIGH_BUG"]);
    add(&fx, "c.ts", &[]);
    add(&fx, "src/d.ts", &["BUG"]);
    fx
}

fn opts(fx: &Fixture, log: &Arc<Mutex<Vec<EnrichProgress>>>) -> EnrichOptions {
    let mut o = EnrichOptions::new(Arc::clone(&fx.store), &fx.pid);
    o.concurrency = Some(1);
    let log = Arc::clone(log);
    o.on_progress = Some(Arc::new(move |p| log.lock().unwrap().push(p)));
    o
}

fn emails(fx: &Fixture, path: &str) -> Vec<String> {
    let r = fx.read(path);
    r.git_info
        .map(|g| g.recent_committers.into_iter().map(|c| c.email).collect())
        .unwrap_or_default()
}

#[test]
fn index_dedupes_by_email_newest_first() {
    let fx = repo();
    let idx = build_git_committer_index(&fx.target, "2 years ago", 5);
    let a: Vec<_> = idx["a.ts"].iter().map(|c| c.name.as_str()).collect();
    assert_eq!(a, ["alice", "bob"]);
    assert_eq!(idx["src/d.ts"][0].email, "carol@example.invalid");
    assert!(!idx["a.ts"][0].date.is_empty());
    let one = build_git_committer_index(&fx.target, "2 years ago", 1);
    assert_eq!(one["a.ts"].len(), 1);
}

#[test]
fn not_a_checkout_gives_empty_history() {
    let fx = setup(&["a.ts"]);
    assert!(build_git_committer_index(&fx.target, "2 years ago", 5).is_empty());
    let mut r = fx.pending("a.ts");
    enrich_file_record(&mut r, &fx.target, "now".into());
    let g = r.git_info.unwrap();
    assert!(g.recent_committers.is_empty());
    assert_eq!(g.enriched_at, "now");
}

#[tokio::test]
async fn enriches_files_with_findings_and_reports_progress() {
    let fx = repo();
    let log = Arc::new(Mutex::new(Vec::new()));
    let out = enrich(opts(&fx, &log)).await.unwrap();
    assert_eq!(out.enriched, 3);
    assert_eq!(emails(&fx, "a.ts"), ["alice@example.invalid", "bob@example.invalid"]);
    assert_eq!(emails(&fx, "b.ts"), ["bob@example.invalid"]);
    assert!(fx.read("c.ts").git_info.is_none(), "no findings, no enrichment");

    let msgs: Vec<String> = log.lock().unwrap().iter().map(|p| p.message.clone()).collect();
    assert!(msgs[0].starts_with("Built git committer index: 3 files in "), "{msgs:?}");
    assert!(msgs.contains(&"a.ts — 2 committer(s), git only".to_owned()), "{msgs:?}");
    assert_eq!(msgs.last().unwrap(), "Enriched 3 files with git history");
    let p = log.lock().unwrap()[1].clone();
    assert_eq!((p.current, p.total), (Some(1), Some(3)));

    // A second run skips what is enriched; --force does them again.
    assert_eq!(enrich(opts(&fx, &log)).await.unwrap().enriched, 0);
    let mut o = opts(&fx, &log);
    o.force = true;
    assert_eq!(enrich(o).await.unwrap().enriched, 3);
}

#[tokio::test]
async fn filter_and_min_severity_use_r1_order() {
    let fx = repo();
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut o = opts(&fx, &log);
    // HIGH_BUG ranks above MEDIUM in enrich, so MEDIUM keeps b.ts and drops BUG.
    o.min_severity = Some(isonomic_audit_core::types::Severity::Medium);
    assert_eq!(enrich(o).await.unwrap().enriched, 2);
    assert!(fx.read("src/d.ts").git_info.is_none());

    let mut o = opts(&fx, &log);
    o.filter = Some("src/".into());
    assert_eq!(enrich(o).await.unwrap().enriched, 1);
    assert_eq!(emails(&fx, "src/d.ts"), ["carol@example.invalid"]);
}

#[tokio::test]
async fn codeowners_ownership_without_a_remote() {
    let fx = repo();
    std::fs::create_dir_all(fx.target.join(".github")).unwrap();
    std::fs::write(fx.target.join(".github/CODEOWNERS"), "* @org/core\n/src/ @carol\n").unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut o = opts(&fx, &log);
    o.ownership = Some(Arc::new(CodeOwners::load(&fx.target, Arc::new(SystemClock))));
    o.force = true;
    assert_eq!(enrich(o).await.unwrap().enriched, 3);
    let d = fx.read("src/d.ts").git_info.unwrap().ownership.unwrap();
    assert_eq!(d.contributors[0].github_username, "carol");
    let a = fx.read("a.ts").git_info.unwrap().ownership.unwrap();
    assert_eq!(a.escalation_teams[0].name, "org/core");
    let msgs: Vec<String> = log.lock().unwrap().iter().map(|p| p.message.clone()).collect();
    assert!(msgs.contains(&"src/d.ts — 1 committer(s), 1 owner(s)".to_owned()), "{msgs:?}");
    assert_eq!(msgs.last().unwrap(), "Enriched 3 files with git history + CODEOWNERS");
}

#[tokio::test]
async fn existing_ownership_is_kept() {
    let fx = repo();
    std::fs::write(fx.target.join("CODEOWNERS"), "* @dave\n").unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut o = opts(&fx, &log);
    o.ownership = Some(Arc::new(CodeOwners::load(&fx.target, Arc::new(SystemClock))));
    enrich(o).await.unwrap();
    // No provider now: the history is refreshed and the ownership stays.
    let mut o = opts(&fx, &log);
    o.force = true;
    enrich(o).await.unwrap();
    let mut r = fx.read("a.ts");
    assert_eq!(
        r.git_info.as_ref().unwrap().ownership.as_ref().unwrap().contributors[0].name,
        "dave"
    );
    // So does the per-file hook process and revalidate use.
    enrich_file_record(&mut r, &fx.target, "later".into());
    let g = r.git_info.unwrap();
    assert_eq!(g.enriched_at, "later");
    assert_eq!(g.recent_committers.len(), 2);
    assert!(g.ownership.is_some());
}
