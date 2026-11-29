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
            "project/src/Orphan.sol:2 sol-push-zero-opcode",
            "project/src/Orphan.sol:8 sol-unchecked-call",
            "project/src/Vault.sol:13 sol-missing-zero-check",
            "project/src/Vault.sol:14 sol-tx-origin",
            "project/src/Vault.sol:15 sol-arbitrary-send-eth",
            "project/src/Vault.sol:15 sol-unchecked-call",
            "project/src/Vault.sol:2 sol-push-zero-opcode",
            "project/src/Vault.sol:22 sol-missing-zero-check",
            "project/src/Vault.sol:9 sol-state-change-without-event",
        ],
        "the suppressed call on line 24, the test and the dependency are left alone"
    );
    let notes = analyzer.notes();
    assert_eq!(notes.len(), 4, "{notes:?}");
    assert!(notes[0].contains("under a library directory") && notes[0].ends_with("Owned.sol"));
    assert!(
        notes[1].contains("only the syntax-level lints ran") && notes[1].ends_with("Orphan.sol")
    );
    assert!(notes[2].contains("could not be read or parsed") && notes[2].ends_with("Bad.sol"));
    assert!(notes[3].starts_with("1 inline lint suppression comment"));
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
            "project/src/Orphan.sol:2 sol-unspecific-solidity-pragma",
            "project/src/Orphan.sol:8 sol-low-level-calls",
            "project/src/Vault.sol:15 sol-low-level-calls",
            "project/src/Vault.sol:2 sol-unspecific-solidity-pragma",
            "project/src/Vault.sol:24 sol-low-level-calls",
            "project/src/Vault.sol:6 sol-centralization-risk",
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

const SEND: &str = "pragma solidity ^0.8.20;\ncontract C {\n    function f(address payable t) external {\n        t.call{value: 1}(\"\");\n    }\n}\n";

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn run(root: &Path, files: &[&str]) -> (Vec<String>, Vec<String>) {
    let analyzer = SolAnalyzer::default();
    let files: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
    let mut hits: Vec<String> = analyzer
        .analyze(root, &files)
        .into_iter()
        .map(|(path, c)| format!("{} {}", path.display(), c.vuln_slug))
        .collect();
    hits.sort();
    hits.dedup();
    (hits, analyzer.notes())
}

/// A scanned repository beside a directory it must not read.
fn repo_with_outside() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let repo = d.path().join("repo");
    let outside = d.path().join("outside");
    write(&outside, "S.sol", "pragma solidity ^0.8.20;\ncontract S {}\n");
    std::fs::create_dir_all(&repo).unwrap();
    (d, repo, outside)
}

#[test]
fn an_import_cannot_leave_the_scanned_directory() {
    let (_d, repo, outside) = repo_with_outside();
    let absolute = outside.join("S.sol");
    for import in [absolute.to_str().unwrap(), "../../outside/S.sol", "../outside/S.sol"] {
        write(&repo, "src/A.sol", &format!("import \"{import}\";\n{SEND}"));
        let (hits, notes) = run(&repo, &["src/A.sol"]);
        // Unresolved, as a missing file is: the syntax-level lints only.
        assert_eq!(
            hits,
            ["src/A.sol sol-push-zero-opcode", "src/A.sol sol-unchecked-call"],
            "{import}"
        );
        assert!(notes[0].contains("could not be analysed in full"), "{import}: {notes:?}");
    }
}

#[cfg(unix)]
#[test]
fn symbolic_links_do_not_lead_out() {
    use std::os::unix::fs::symlink;
    let (_d, repo, outside) = repo_with_outside();
    // A library directory, an import and a source that are links out.
    symlink(&outside, repo.join("lib")).unwrap();
    write(&repo, "src/A.sol", &format!("import \"lib/S.sol\";\nimport \"./L.sol\";\n{SEND}"));
    symlink(outside.join("S.sol"), repo.join("src/L.sol")).unwrap();
    let (hits, notes) = run(&repo, &["src/A.sol", "src/L.sol"]);
    assert_eq!(hits, ["src/A.sol sol-push-zero-opcode", "src/A.sol sol-unchecked-call"]);
    assert!(notes.iter().any(|n| n.contains("lead outside") && n.ends_with("L.sol")), "{notes:?}");
}

#[cfg(unix)]
#[test]
fn a_link_inside_the_directory_is_linted_under_its_own_name() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "other/Real.sol", SEND);
    std::fs::create_dir_all(d.path().join("src")).unwrap();
    std::os::unix::fs::symlink("../other/Real.sol", d.path().join("src/Link.sol")).unwrap();
    let (hits, _) = run(d.path(), &["src/Link.sol"]);
    assert!(hits.contains(&"src/Link.sol sol-unchecked-call".to_owned()), "{hits:?}");
    assert!(hits.iter().all(|h| h.starts_with("src/Link.sol ")), "{hits:?}");
    let (hits, _) = run(d.path(), &["src/Link.sol", "other/Real.sol"]);
    assert!(hits.contains(&"src/Link.sol sol-unchecked-call".to_owned()), "{hits:?}");
    assert!(hits.contains(&"other/Real.sol sol-unchecked-call".to_owned()), "{hits:?}");
}

#[test]
fn an_oversized_or_special_import_is_not_read() {
    let d = tempfile::tempdir().unwrap();
    let big = vec![b' '; (isonomic_audit_sol::run::MAX_SOURCE_BYTES + 1) as usize];
    std::fs::create_dir_all(d.path().join("src")).unwrap();
    std::fs::write(d.path().join("src/Big.sol"), big).unwrap();
    write(d.path(), "src/A.sol", &format!("import \"./Big.sol\";\n{SEND}"));
    write(d.path(), "src/B.sol", &format!("import \"/dev/zero\";\n{SEND}"));
    let (hits, notes) = run(d.path(), &["src/A.sol", "src/B.sol", "src/Big.sol"]);
    assert_eq!(
        hits,
        [
            "src/A.sol sol-push-zero-opcode",
            "src/A.sol sol-unchecked-call",
            "src/B.sol sol-push-zero-opcode",
            "src/B.sol sol-unchecked-call",
        ]
    );
    assert!(notes.iter().any(|n| n.contains("could not be read") && n.ends_with("Big.sol")));
}

#[test]
fn a_config_cannot_call_the_sources_a_library() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "foundry.toml", "[profile.default]\nlibs = [\"src\", \"lib\"]\n");
    write(d.path(), "src/A.sol", SEND);
    write(d.path(), "lib/x/X.sol", SEND);
    let (hits, notes) = run(d.path(), &["src/A.sol", "lib/x/X.sol"]);
    assert!(hits.contains(&"src/A.sol sol-arbitrary-send-eth".to_owned()), "{hits:?}");
    assert!(hits.iter().all(|h| h.starts_with("src/A.sol ")), "{hits:?}");
    // What is skipped as a dependency is always said.
    assert!(notes[0].starts_with("1 Solidity file(s) are under a library directory"), "{notes:?}");
    assert!(notes[0].ends_with("lib/x/X.sol"));
}

#[test]
fn a_type_nested_too_deep_is_not_parsed() {
    let d = tempfile::tempdir().unwrap();
    let deep = format!("contract R {{ uint{} x; }}\n", "[]".repeat(50_000));
    write(d.path(), "src/Deep.sol", &deep);
    write(
        d.path(),
        "src/Parens.sol",
        &format!("contract P {{ uint x = {}1{}; }}\n", "(".repeat(50_000), ")".repeat(50_000)),
    );
    write(d.path(), "src/A.sol", SEND);
    let (hits, notes) = run(d.path(), &["src/A.sol", "src/Deep.sol", "src/Parens.sol"]);
    assert!(hits.contains(&"src/A.sol sol-arbitrary-send-eth".to_owned()), "{hits:?}");
    assert!(
        notes.iter().any(|n| n.starts_with("2 Solidity file(s) could not be read")),
        "{notes:?}"
    );
}

#[cfg(unix)]
#[test]
fn a_config_that_is_a_link_out_or_a_device_is_not_read() {
    use std::os::unix::fs::symlink;
    let (_d, repo, outside) = repo_with_outside();
    write(&outside, "foundry.toml", "[profile.default]\nlibs = [\"src\"]\nsrc = \"x\"\n");
    symlink(outside.join("foundry.toml"), repo.join("foundry.toml")).unwrap();
    symlink("/dev/zero", repo.join("remappings.txt")).unwrap();
    write(&repo, "src/A.sol", SEND);
    let (hits, _) = run(&repo, &["src/A.sol"]);
    assert!(hits.contains(&"src/A.sol sol-arbitrary-send-eth".to_owned()), "{hits:?}");
}

#[test]
fn one_unresolved_import_leaves_the_other_files_their_full_run() {
    let d = tempfile::tempdir().unwrap();
    let mut files = Vec::new();
    for i in 0..9 {
        let name = format!("src/F{i}.sol");
        let import = if i == 4 { "import \"nowhere/X.sol\";\n" } else { "" };
        write(
            d.path(),
            &name,
            &format!("{import}{}", SEND.replace("contract C", &format!("contract C{i}"))),
        );
        files.push(name);
    }
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    let (hits, notes) = run(d.path(), &files);
    let full = hits.iter().filter(|h| h.ends_with("sol-arbitrary-send-eth")).count();
    assert_eq!(full, 8, "{hits:?}");
    assert!(hits.contains(&"src/F4.sol sol-unchecked-call".to_owned()));
    assert!(notes[0].starts_with("1 Solidity file(s) could not be analysed in full"), "{notes:?}");
}
