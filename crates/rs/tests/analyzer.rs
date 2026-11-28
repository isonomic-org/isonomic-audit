// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The analyzer over a small workspace: candidates, tiers, what it leaves
//! alone and what it will not read.

use std::path::{Path, PathBuf};

use isonomic_audit_core::registry::{NoiseTier, ProjectAnalyzer};
use isonomic_audit_rs::analyzer::RsAnalyzer;

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn run(analyzer: &RsAnalyzer, root: &Path, files: &[&str]) -> Vec<String> {
    let files: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
    let mut out: Vec<String> = analyzer
        .analyze(root, &files)
        .into_iter()
        .map(|(path, c)| format!("{}:{} {}", path.display(), c.line_numbers[0], c.vuln_slug))
        .collect();
    out.sort();
    out
}

const SIGNER: &str = "pub fn sign(key: Option<[u8; 32]>) -> [u8; 32] {\n    key.unwrap()\n}\n";

#[test]
fn hits_become_candidates() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "Cargo.toml", "[workspace]\nmembers = [\"signer\"]\n");
    write(d.path(), "signer/Cargo.toml", "[package]\nname = \"signer\"\n");
    write(d.path(), "signer/src/lib.rs", SIGNER);
    write(d.path(), "signer/tests/it.rs", SIGNER);
    write(d.path(), "signer/src/broken.rs", "fn f( {");
    write(d.path(), "Cargo.lock", "version = 3\n");
    write(d.path(), "README.md", "x.unwrap()\n");
    let files = [
        "Cargo.toml",
        "signer/Cargo.toml",
        "signer/src/lib.rs",
        "signer/tests/it.rs",
        "signer/src/broken.rs",
        "Cargo.lock",
        "README.md",
        "gone.rs",
    ];
    let analyzer = RsAnalyzer::default();
    assert_eq!(
        run(&analyzer, d.path(), &files),
        // The member's manifest is not where Cargo reads profiles from,
        // and the integration test is not part of a plain build.
        ["Cargo.toml:1 rs-overflow-check", "signer/src/lib.rs:2 rs-unsafe-unwrap"]
    );
    let all = analyzer.analyze(d.path(), &[PathBuf::from("signer/src/lib.rs")]);
    assert_eq!(all[0].1.matched_pattern, "Unsafe usage of `unwrap`");
    assert_eq!(all[0].1.snippet, SIGNER);

    run(&analyzer, d.path(), &files);
    let notes = analyzer.notes();
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(notes[0].starts_with("2 Rust file(s) could not be read or parsed"), "{notes:?}");
    assert!(notes[0].ends_with("gone.rs, signer/src/broken.rs"), "{notes:?}");
    assert!(notes[1].contains("no advisory database"), "{notes:?}");
}

#[test]
fn a_package_outside_any_workspace_has_its_own_profile() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "a/Cargo.toml", "[package]\nname = \"a\"\n\n[profile.release]\nlto = true\n");
    write(
        d.path(),
        "b/Cargo.toml",
        "[package]\nname = \"b\"\n[profile.release]\noverflow-checks = true\n",
    );
    let found = run(&RsAnalyzer::default(), d.path(), &["a/Cargo.toml", "b/Cargo.toml"]);
    assert_eq!(found, ["a/Cargo.toml:4 rs-overflow-check"]);
}

#[test]
fn the_advisory_database_is_the_operators() {
    let d = tempfile::tempdir().unwrap();
    let case = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ours/known-vulnerabilities");
    std::fs::copy(case.join("vulnerable-1.lock"), d.path().join("Cargo.lock")).unwrap();
    let analyzer = RsAnalyzer::default().with_advisory_db(Some(case.join("db")));
    assert_eq!(
        run(&analyzer, d.path(), &["Cargo.lock"]),
        ["Cargo.lock:10 rs-known-vulnerabilities"]
    );
    assert!(analyzer.notes().is_empty());
}

#[test]
fn severity_sets_the_tier() {
    let a = RsAnalyzer::default();
    assert_eq!(a.noise_tier("rs-overflow-check"), Some(NoiseTier::Precise));
    assert_eq!(a.noise_tier("rs-unsafe-unwrap"), Some(NoiseTier::Normal));
    assert_eq!(a.noise_tier("rs-assert-violation"), Some(NoiseTier::Noisy));
    assert_eq!(a.noise_tier("rs-not-a-detector"), None);
    assert_eq!(a.noise_tier("unsafe-unwrap"), None);
    assert!(!a.fails_scan("rs-overflow-check"));
}

#[cfg(unix)]
#[test]
fn nothing_outside_the_scanned_directory_is_read() {
    let d = tempfile::tempdir().unwrap();
    let (repo, outside) = (d.path().join("repo"), d.path().join("outside"));
    write(&outside, "lib.rs", SIGNER);
    write(&outside, "Cargo.toml", "[workspace]\n");
    write(&repo, "src/ok.rs", SIGNER);
    std::os::unix::fs::symlink(outside.join("lib.rs"), repo.join("src/link.rs")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", repo.join("src/zero.rs")).unwrap();
    // A package under a workspace that is outside the scan is its own root.
    write(&repo, "Cargo.toml", "[package]\nname = \"a\"\n");
    let analyzer = RsAnalyzer::default();
    let files = ["src/ok.rs", "src/link.rs", "src/zero.rs", "Cargo.toml"];
    assert_eq!(
        run(&analyzer, &repo, &files),
        ["Cargo.toml:1 rs-overflow-check", "src/ok.rs:2 rs-unsafe-unwrap"]
    );
    assert!(analyzer.notes()[0].starts_with("2 Rust file(s) could not be read"));
}

#[test]
fn tests_benches_and_examples_are_left_out_beside_their_package_only() {
    let d = tempfile::tempdir().unwrap();
    let on = "[profile.release]\noverflow-checks = true\n";
    write(d.path(), "Cargo.toml", &format!("[package]\nname = \"a\"\n{on}"));
    // Not a package: its `examples` are ordinary source.
    write(d.path(), "src/Cargo.toml", "");
    // A package that builds its library from `examples`.
    write(
        d.path(),
        "odd/Cargo.toml",
        &format!("[package]\nname = \"odd\"\n[lib]\npath = \"examples/lib.rs\"\n{on}"),
    );
    let files = [
        "Cargo.toml",
        "src/Cargo.toml",
        "odd/Cargo.toml",
        "src/lib.rs",
        // Declaring a module behind `cfg(test)` in one file does not hide
        // the file it names.
        "src/real.rs",
        "src/examples/prod.rs",
        "examples/demo.rs",
        "benches/b.rs",
        "tests/it.rs",
        "odd/examples/lib.rs",
        "odd/tests/it.rs",
    ];
    write(d.path(), "src/lib.rs", "#[cfg(test)]\nmod real;\n#[cfg(test)]\nmod Cargo;\n");
    for file in &files[4..] {
        write(d.path(), file, SIGNER);
    }
    assert_eq!(
        run(&RsAnalyzer::default(), d.path(), &files),
        [
            "odd/examples/lib.rs:2 rs-unsafe-unwrap",
            "src/examples/prod.rs:2 rs-unsafe-unwrap",
            "src/real.rs:2 rs-unsafe-unwrap"
        ]
    );
}

#[test]
fn a_file_of_nothing_but_hits_is_cut_short_and_named() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "src/lib.rs", &format!("fn f() {{\n{}}}\n", "    1 ^ 1;\n".repeat(1000)));
    let analyzer = RsAnalyzer::default();
    assert_eq!(run(&analyzer, d.path(), &["src/lib.rs"]).len(), 200);
    assert_eq!(
        analyzer.notes(),
        ["1 Rust file(s) had more than 200 hits of one detector; the rest were left out: \
          src/lib.rs"]
    );
}

#[test]
fn nothing_starts_after_the_time_budget() {
    let d = tempfile::tempdir().unwrap();
    write(d.path(), "src/lib.rs", SIGNER);
    let analyzer = RsAnalyzer::default().with_time_budget(std::time::Duration::ZERO);
    assert!(run(&analyzer, d.path(), &["src/lib.rs"]).is_empty());
    assert_eq!(
        analyzer.notes(),
        ["1 Rust file(s) were not reached in the time allowed and were not analysed: src/lib.rs"]
    );
}
