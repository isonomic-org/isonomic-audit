// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Ports of R1's `detect-tech.test.ts` and `scan-files.test.ts`, plus the
//! rescan property: scanning an unchanged tree twice changes no candidate.

use std::fs;
use std::path::Path;

use isonomic_audit_core::Num;
use isonomic_audit_core::paths::DataRoot;
use isonomic_audit_core::registry::MatcherGate;
use isonomic_audit_core::store::Store;
use isonomic_audit_core::types::ScanMode;
use isonomic_audit_scanner::gate::evaluate_gate;
use isonomic_audit_scanner::matchers;
use isonomic_audit_scanner::scan::{ScanFilesParams, ScanParams, scan, scan_files};
use isonomic_audit_scanner::tech::detect_tech;

fn write(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

fn tags(root: &Path) -> Vec<String> {
    detect_tech(root, "2026-01-01T00:00:00.000Z").tags
}

#[test]
fn detect_tech_cases() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    assert!(tags(r).is_empty(), "no manifests");

    write(r, "package.json", r#"{"dependencies":{"next":"15.0.0","react":"19.0.0"}}"#);
    let t = tags(r);
    for want in ["nextjs", "react", "node"] {
        assert!(t.contains(&want.to_owned()), "{want} in {t:?}");
    }

    write(r, "package.json", r#"{"dependencies":{"express":"^4"}}"#);
    assert!(tags(r).contains(&"express".to_owned()));

    write(r, "package.json", r#"{"dependencies":{"@nestjs/core":"^10","@nestjs/common":"^10"}}"#);
    assert!(tags(r).contains(&"nestjs".to_owned()), "prefix scan");
}

#[test]
fn detect_tech_php_python_ruby_go() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    write(r, "composer.json", r#"{"require":{"laravel/framework":"^11","php":"^8.2"}}"#);
    let t = tags(r);
    assert!(t.contains(&"laravel".to_owned()) && t.contains(&"php".to_owned()), "{t:?}");
    write(r, "composer.json", r#"{"require":{"monolog/monolog":"^3"}}"#);
    let t = tags(r);
    assert!(t.contains(&"php".to_owned()) && !t.contains(&"laravel".to_owned()), "{t:?}");
    fs::remove_file(r.join("composer.json")).unwrap();

    write(r, "manage.py", "#!/usr/bin/env python\n");
    write(r, "requirements.txt", "Django==5.0\nrequests==2.32\n");
    let t = tags(r);
    assert!(t.contains(&"django".to_owned()) && t.contains(&"python".to_owned()), "{t:?}");

    write(
        r,
        "pyproject.toml",
        "[project]\nname = \"x\"\ndependencies = [\"fastapi\", \"uvicorn\"]\n",
    );
    assert!(tags(r).contains(&"fastapi".to_owned()));

    write(r, "Gemfile", "source \"https://rubygems.org\"\ngem \"rails\", \"~> 8.0\"\n");
    assert!(tags(r).contains(&"rails".to_owned()));

    write(
        r,
        "go.mod",
        "module example.com/x\n\nrequire (\n  github.com/gin-gonic/gin v1.10.0\n)\n",
    );
    let t = tags(r);
    assert!(t.contains(&"gin".to_owned()) && t.contains(&"go".to_owned()), "{t:?}");

    write(r, "Cargo.toml", "[workspace.dependencies]\ngpui = { git = \"x\" }\naxum = \"0.8\"\n");
    let t = tags(r);
    for want in ["rust", "axum", "gpui"] {
        assert!(t.contains(&want.to_owned()), "{want} in {t:?}");
    }
}

#[test]
fn detect_tech_polyglot() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    write(r, "apps/web/package.json", r#"{"dependencies":{"next":"15.0.0"}}"#);
    write(r, "package.json", r#"{"dependencies":{"next":"15.0.0"}}"#);
    write(r, "manage.py", "");
    write(r, "requirements.txt", "Django==5.0");
    write(r, "Gemfile", "gem \"rails\"");
    let t = tags(r);
    for want in ["nextjs", "django", "rails"] {
        assert!(t.contains(&want.to_owned()), "{want} in {t:?}");
    }
}

fn laravel_slash(_: &str, c: &str) -> bool {
    c.contains("laravel/")
}

fn always(_: &str, _: &str) -> bool {
    true
}

#[test]
fn evaluate_gate_cases() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    let det = detect_tech(r, "t");
    assert!(evaluate_gate(None, &det, r));

    write(r, "package.json", r#"{"dependencies":{"express":"^4"}}"#);
    let det = detect_tech(r, "t");
    assert!(evaluate_gate(
        Some(&MatcherGate { tech: &["express"], ..Default::default() }),
        &det,
        r
    ));
    assert!(!evaluate_gate(
        Some(&MatcherGate { tech: &["laravel"], ..Default::default() }),
        &det,
        r
    ));

    let sentinel = MatcherGate {
        sentinel_files: &["composer.json"],
        sentinel_contains: Some(laravel_slash),
        ..Default::default()
    };
    write(r, "composer.json", r#"{"require":{"laravel/framework":"^11"}}"#);
    let det = detect_tech(r, "t");
    assert!(evaluate_gate(Some(&sentinel), &det, r));
    let union = MatcherGate {
        tech: &["rails"],
        sentinel_files: &["composer.json"],
        sentinel_contains: Some(always),
    };
    assert!(evaluate_gate(Some(&union), &det, r));

    write(r, "composer.json", r#"{"require":{"monolog/monolog":"^3"}}"#);
    let det = detect_tech(r, "t");
    assert!(!evaluate_gate(Some(&sentinel), &det, r));
}

struct Project {
    root: tempfile::TempDir,
    _data: tempfile::TempDir,
    store: Store,
}

fn project(files: &[(&str, &str)]) -> Project {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    for (rel, content) in files {
        write(root.path(), rel, content);
    }
    let store = Store::new(DataRoot::new(data.path()));
    Project { root, _data: data, store }
}

#[test]
fn scan_honours_every_named_matcher() {
    let p = project(&[]);
    let all = matchers::r1::all();
    let slugs = vec!["php-laravel-route".to_owned(), "xss".to_owned()];
    let out = scan(
        &p.store,
        ScanParams {
            project_id: "matcher-honor-test",
            root: p.root.path(),
            matchers: &all,
            analyzers: &[],
            matcher_slugs: Some(&slugs),
            ignore_paths: None,
        },
        &mut |_| {},
    )
    .unwrap();
    for s in &slugs {
        assert!(out.active_matchers.contains(s), "{s} active");
        assert!(!out.skipped_matchers.contains(s), "{s} not skipped");
    }
}

fn files(paths: &[&str]) -> Vec<String> {
    paths.iter().map(|s| (*s).to_owned()).collect()
}

fn run_files(
    p: &Project,
    id: &str,
    paths: &[String],
    source: Option<&str>,
) -> isonomic_audit_scanner::scan::ScanFilesOutcome {
    let all = matchers::r1::all();
    scan_files(
        &p.store,
        ScanFilesParams {
            project_id: id,
            root: p.root.path(),
            matchers: &all,
            file_paths: paths,
            analyzers: &[],
            matcher_slugs: None,
            source: source.map(str::to_owned),
        },
        &mut |_| {},
    )
    .unwrap()
}

#[test]
fn scan_files_writes_a_record_for_every_listed_file() {
    let p = project(&[
        ("src/no-match.txt", "this is a plain text file with no matchable content\n"),
        ("src/maybe-hit.ts", "import { something } from './x';\n"),
    ]);
    let out =
        run_files(&p, "t1", &files(&["src/no-match.txt", "src/maybe-hit.ts"]), Some("files:test"));
    assert_eq!(out.files_scanned, 2);
    let mut got: Vec<_> =
        p.store.load_all_file_records("t1").unwrap().into_iter().map(|r| r.file_path).collect();
    got.sort();
    assert_eq!(got, ["src/maybe-hit.ts", "src/no-match.txt"]);
    let rec = p.store.read_file_record("t1", "src/no-match.txt").unwrap().unwrap();
    assert!(rec.candidates.is_empty());
    assert!(!rec.file_hash.is_empty());
    assert_eq!(rec.last_scanned_run_id, out.run_id);
}

#[test]
fn scan_files_records_mode_and_source() {
    let p = project(&[("a.js", "const x = 1;\n")]);
    let out = run_files(&p, "t2", &files(&["a.js"]), Some("git-diff:origin/main"));
    let meta = p.store.read_run_meta("t2", &out.run_id).unwrap();
    let sc = meta.scanner_config.expect("scanner config");
    assert_eq!(sc.mode, Some(ScanMode::Files));
    assert_eq!(sc.source.as_deref(), Some("git-diff:origin/main"));
    assert_eq!(sc.file_count, Some(Num::from(1usize)));
}

#[test]
fn scan_files_skips_missing_paths() {
    let p = project(&[("real.ts", "x\n")]);
    let out = run_files(&p, "t3", &files(&["real.ts", "ghost.ts"]), None);
    assert_eq!(out.files_scanned, 2);
    let got: Vec<_> =
        p.store.load_all_file_records("t3").unwrap().into_iter().map(|r| r.file_path).collect();
    assert_eq!(got, ["real.ts"]);
}

#[cfg(unix)]
#[test]
fn scan_files_skips_paths_outside_the_root() {
    let outside = tempfile::tempdir().unwrap();
    let secret = "const q = \"SELECT * FROM users WHERE id = \" + req.query.id;\n";
    write(outside.path(), "secret.ts", secret);
    let p = project(&[("real.ts", "x\n")]);
    std::os::unix::fs::symlink(outside.path().join("secret.ts"), p.root.path().join("link.ts"))
        .unwrap();
    std::os::unix::fs::symlink(outside.path(), p.root.path().join("dir")).unwrap();
    let up = format!("../{}/secret.ts", outside.path().file_name().unwrap().to_str().unwrap());
    let abs = outside.path().join("secret.ts").to_str().unwrap().to_owned();
    let list = files(&["real.ts", "link.ts", "dir/secret.ts", &up, &abs]);
    run_files(&p, "t3b", &list, None);
    let got: Vec<_> =
        p.store.load_all_file_records("t3b").unwrap().into_iter().map(|r| r.file_path).collect();
    assert_eq!(got, ["real.ts"]);
}

#[test]
fn scan_files_rescan_keeps_candidates() {
    let p =
        project(&[("src/x.ts", "const q = \"SELECT * FROM users WHERE id = \" + req.query.id;\n")]);
    let list = files(&["src/x.ts"]);
    run_files(&p, "t4", &list, None);
    let before = p.store.read_file_record("t4", "src/x.ts").unwrap().unwrap();
    assert!(!before.candidates.is_empty(), "the SQL matchers fire");
    run_files(&p, "t4", &list, None);
    let after = p.store.read_file_record("t4", "src/x.ts").unwrap().unwrap();
    assert_eq!(after.candidates, before.candidates);
}

#[test]
fn full_scan_twice_changes_no_candidate() {
    let p = project(&[
        ("src/a.ts", "const q = \"SELECT * FROM users WHERE id = \" + req.query.id;\n"),
        ("src/b.ts", "el.innerHTML = req.body.html;\nexec(`ls ${req.query.dir}`);\n"),
        ("src/c.py", "os.system('rm ' + request.args['p'])\n"),
        ("README.md", "ignored\n"),
        ("node_modules/x/i.js", "eval(req.body.x)\n"),
    ]);
    let all = matchers::r1::all();
    let go = || {
        scan(
            &p.store,
            ScanParams {
                project_id: "twice",
                root: p.root.path(),
                matchers: &all,
                analyzers: &[],
                matcher_slugs: None,
                ignore_paths: None,
            },
            &mut |_| {},
        )
        .unwrap()
    };
    let first = go();
    let snap = |s: &Store| {
        let mut v: Vec<_> = s
            .load_all_file_records("twice")
            .unwrap()
            .into_iter()
            .map(|r| (r.file_path, r.candidates, r.file_hash))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    };
    let a = snap(&p.store);
    assert!(a.iter().all(|(f, _, _)| f.starts_with("src/")), "ignore list applies: {a:?}");
    assert!(!a.is_empty() && first.candidate_count == a.len());
    let second = go();
    assert_eq!(snap(&p.store), a);
    assert_eq!(second.candidate_count, first.candidate_count);
}
