// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The analyzer over a small project: candidates, tiers, the fallback for
//! unresolved imports, and what it leaves alone.

use std::path::{Path, PathBuf};

use isonomic_audit_core::registry::{NoiseTier, ProjectAnalyzer};
use isonomic_audit_sol::analyzer::SolAnalyzer;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn files() -> Vec<PathBuf> {
    [
        "project/src/Vault.sol",
        "project/src/Orphan.sol",
        "project/src/Bad.sol",
        "project/test/Vault.t.sol",
        "project/lib/dep/src/Owned.sol",
        "project/foundry.toml",
    ]
    .iter()
    .map(PathBuf::from)
    .collect()
}

fn found(analyzer: &SolAnalyzer) -> Vec<String> {
    let mut out: Vec<String> = analyzer
        .analyze(&fixture(), &files())
        .into_iter()
        .map(|(path, c)| format!("{}:{} {}", path.display(), c.line_numbers[0], c.vuln_slug))
        .collect();
    out.sort();
    out
}

#[test]
fn lints_become_candidates() {
    let analyzer = SolAnalyzer::default();
    assert_eq!(
        found(&analyzer),
        [
            // Imports unresolved: the syntax-level lints only, so the
            // exponent lint, which needs types, is not here.
            "project/src/Orphan.sol:8 sol-unchecked-call",
            "project/src/Vault.sol:13 sol-missing-zero-check",
            "project/src/Vault.sol:14 sol-tx-origin",
            "project/src/Vault.sol:15 sol-arbitrary-send-eth",
            "project/src/Vault.sol:15 sol-unchecked-call",
            "project/src/Vault.sol:22 sol-missing-zero-check",
        ],
        "the suppressed call on line 24, the test and the dependency are left alone"
    );
    let notes = analyzer.notes();
    assert_eq!(notes.len(), 3, "{notes:?}");
    assert!(
        notes[0].contains("only the syntax-level lints ran") && notes[0].ends_with("Orphan.sol")
    );
    assert!(notes[1].contains("could not be parsed") && notes[1].ends_with("Bad.sol"));
    assert!(notes[2].starts_with("1 inline lint suppression comment"));
}

#[test]
fn a_candidate_carries_the_message_and_a_snippet() {
    let analyzer = SolAnalyzer::default();
    let all = analyzer.analyze(&fixture(), &files());
    let (path, c) = all.iter().find(|(_, c)| c.vuln_slug == "sol-tx-origin").unwrap();
    assert_eq!(path, Path::new("project/src/Vault.sol"));
    assert_eq!(c.matched_pattern, "`tx.origin` is used for authorization");
    assert_eq!(c.snippet.lines().count(), 5);
    assert!(c.snippet.contains("require(tx.origin == owner"));
}

#[test]
fn severities_select_the_lints() {
    let analyzer = SolAnalyzer::new(&["info".to_owned()]).unwrap();
    assert_eq!(
        found(&analyzer),
        [
            "project/src/Orphan.sol:8 sol-low-level-calls",
            "project/src/Vault.sol:15 sol-low-level-calls",
            "project/src/Vault.sol:24 sol-low-level-calls",
        ]
    );
    assert!(found(&SolAnalyzer::new(&[]).unwrap()).is_empty());
    assert!(SolAnalyzer::new(&["critical".to_owned()]).is_err());
}

#[test]
fn severity_sets_the_tier_and_the_scan_gate() {
    let a = SolAnalyzer::default();
    assert_eq!(a.noise_tier("sol-unchecked-call"), Some(NoiseTier::Precise));
    assert_eq!(a.noise_tier("sol-tx-origin"), Some(NoiseTier::Normal));
    assert_eq!(a.noise_tier("sol-low-level-calls"), Some(NoiseTier::Noisy));
    assert_eq!(a.noise_tier("sol-not-a-lint"), None);
    assert_eq!(a.noise_tier("unchecked-call"), None);
    assert!(a.fails_scan("sol-unchecked-call"));
    assert!(!a.fails_scan("sol-tx-origin"));
    assert!(!a.fails_scan("xss"));
}

#[test]
fn a_file_outside_any_project_is_linted_from_the_root() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(
        d.path().join("Lone.sol"),
        "pragma solidity ^0.8.20;\ncontract Lone {\n    function f(address t) external {\n        t.call(\"\");\n    }\n}\n",
    )
    .unwrap();
    let analyzer = SolAnalyzer::default();
    let all = analyzer.analyze(d.path(), &[PathBuf::from("Lone.sol"), PathBuf::from("gone.sol")]);
    let slugs: Vec<&str> = all.iter().map(|(_, c)| c.vuln_slug.as_str()).collect();
    assert!(slugs.contains(&"sol-unchecked-call"), "{slugs:?}");
    assert!(all.iter().all(|(p, _)| p == Path::new("Lone.sol")));
}
