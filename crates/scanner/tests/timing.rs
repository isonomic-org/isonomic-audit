// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Timing: pathological input per matcher, and the Milestone 1 gate of a
//! 2,000-file scan in under 15 seconds.

use std::fs;
use std::time::{Duration, Instant};

use isonomic_audit_core::paths::DataRoot;
use isonomic_audit_core::store::Store;
use isonomic_audit_scanner::matchers;
use isonomic_audit_scanner::scan::{ScanParams, scan};

/// Inputs shaped to make a backtracking engine or a quadratic hand loop
/// blow up: long runs of one character, of near-miss tokens, and of
/// unclosed brackets and quotes.
fn pathological() -> Vec<String> {
    let mut v = vec![
        "a".repeat(200_000),
        " ".repeat(200_000),
        "(".repeat(50_000),
        "\"".repeat(50_000),
        "{".repeat(50_000) + &"}".repeat(10),
        "x\n".repeat(100_000),
        "req.".repeat(40_000),
        "Command::new(".repeat(10_000),
        "SELECT * FROM ".repeat(10_000),
        "<script".repeat(20_000),
        "${".repeat(40_000),
        "await ".repeat(30_000),
    ];
    // Every matcher's own examples, repeated: the shapes its patterns
    // nearly match.
    for m in matchers::builtin() {
        let joined = m.examples().join("\n");
        if !joined.is_empty() {
            v.push(joined.repeat((20_000 / joined.len()).max(1)));
        }
    }
    v
}

#[test]
fn pathological_input_per_matcher() {
    let inputs = pathological();
    let budget =
        if cfg!(debug_assertions) { Duration::from_secs(20) } else { Duration::from_secs(2) };
    for m in matchers::builtin() {
        let path = m.examples().first().map_or("src/a.ts", |_| "src/auth/handler.ts");
        let start = Instant::now();
        for input in &inputs {
            let _ = m.matches(input, path);
        }
        let took = start.elapsed();
        assert!(took < budget, "{} took {took:?} over the pathological set", m.slug());
    }
}

#[test]
fn two_thousand_files_under_fifteen_seconds() {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let bodies = [
        (
            "ts",
            "import express from 'express';\nconst q = \"SELECT * FROM users WHERE id = \" + req.query.id;\napp.get('/x', (req, res) => res.send(req.body));\n",
        ),
        (
            "py",
            "import os\n@app.route('/run')\ndef run():\n    os.system('ls ' + request.args['d'])\n",
        ),
        (
            "rs",
            "use std::process::Command;\nfn h(req: Req) { let p = root.join(&req.path); Command::new(&req.tool).spawn().unwrap(); }\n",
        ),
        (
            "go",
            "package main\nfunc h(w http.ResponseWriter, r *http.Request) { exec.Command(r.URL.Query().Get(\"c\")) }\n",
        ),
    ];
    for i in 0..2000 {
        let (ext, body) = bodies[i % bodies.len()];
        let p = root.path().join(format!("src/m{}/f{i}.{ext}", i / 100));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body.repeat(20)).unwrap();
    }
    let store = Store::new(DataRoot::new(data.path()));
    let all = matchers::builtin();
    let start = Instant::now();
    let out = scan(
        &store,
        ScanParams {
            project_id: "timing",
            root: root.path(),
            matchers: &all,
            analyzers: &[],
            matcher_slugs: None,
            ignore_paths: None,
        },
        &mut |_| {},
    )
    .unwrap();
    let took = start.elapsed();
    assert!(out.candidate_count > 0);
    assert!(took < Duration::from_secs(15), "2,000 files took {took:?}");
    eprintln!("2,000 files: {took:?}, {} records", out.candidate_count);
}
