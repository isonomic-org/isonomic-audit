// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! report, export (json, md-dir) and metrics against R1's own output at
//! the pin over the same data (`fixtures/report-samples/`, written by
//! `cargo xtask report-samples`).

use std::fs;
use std::path::{Path, PathBuf};

use isonomic_audit_core::Store;
use isonomic_audit_core::paths::DataRoot;
use isonomic_audit_core::types::Severity;
use isonomic_audit_report::export::{
    ExportFilters, collect, list_project_ids, to_json_string, write_md_dir,
};
use isonomic_audit_report::metrics::{Palette, get_metrics, render_metrics};
use isonomic_audit_report::report::{report_json, report_markdown, select};
use serde_json::Value;

const NOW: &str = "2026-11-10T12:00:00.000Z";

fn samples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/report-samples")
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy(&e.path(), &t)
        } else {
            fs::copy(e.path(), t).map(|_| ()).unwrap()
        }
    }
}

fn store() -> (tempfile::TempDir, Store) {
    let d = tempfile::tempdir().unwrap();
    copy(&samples().join("input"), &d.path().join("data"));
    let s = Store::new(DataRoot::new(d.path().join("data")));
    (d, s)
}

fn expected(name: &str) -> String {
    fs::read_to_string(samples().join("expected").join(name)).unwrap()
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

#[test]
fn report_matches() {
    let (_d, s) = store();
    let all = s.load_all_file_records("alpha").unwrap();
    let records = select(&all, None);
    assert_eq!(
        json(&serde_json::to_string(&report_json(&records, "alpha", None, NOW)).unwrap()),
        json(&expected("report.json"))
    );
    assert_eq!(report_markdown(&records, "alpha", NOW), expected("report.md"));
    let run2 = select(&all, Some("run-2"));
    assert_eq!(report_markdown(&run2, "alpha", NOW), expected("report-run-2.md"));
}

fn sev(s: &str) -> Severity {
    serde_json::from_value(Value::String(s.into())).unwrap()
}

#[test]
fn export_cases_match() {
    let (_d, s) = store();
    let all = list_project_ids(&s);
    assert_eq!(all, ["alpha", "beta"]);
    let cases: Vec<(&str, ExportFilters, Vec<String>)> = vec![
        ("all", ExportFilters::default(), all.clone()),
        (
            "min-high",
            ExportFilters { min_severity: Some(sev("HIGH")), ..Default::default() },
            all.clone(),
        ),
        (
            "include-resolved",
            ExportFilters { include_resolved: true, ..Default::default() },
            all.clone(),
        ),
        (
            "true-positive",
            ExportFilters { only_true_positive: true, ..Default::default() },
            all.clone(),
        ),
        (
            "only-slugs",
            ExportFilters {
                only_slugs: vec!["ssrf".into(), "xss".into()],
                include_resolved: true,
                ..Default::default()
            },
            all.clone(),
        ),
        ("require-owner", ExportFilters { require_owner: true, ..Default::default() }, all.clone()),
        (
            "since",
            ExportFilters {
                since_ms: isonomic_audit_core::clock::ms_from_iso("2026-11-04T00:00:00.000Z"),
                ..Default::default()
            },
            all.clone(),
        ),
        ("marker", ExportFilters { only_marker: Some(2.0), ..Default::default() }, all.clone()),
    ];
    for (name, f, ids) in cases {
        let out = collect(&s, &ids, &f);
        let got = to_json_string(&out.findings) + "\n";
        let want = expected(&format!("export-{name}.json"));
        assert_eq!(json(&got), json(&want), "{name}");
        assert_eq!(got, want, "{name}: text");
    }
}

fn tree(root: &Path, base: &Path, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<_> = fs::read_dir(root).unwrap().map(|e| e.unwrap().path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            tree(&p, base, out);
        } else {
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            out.push((rel, fs::read_to_string(&p).unwrap()));
        }
    }
}

#[test]
fn md_dir_matches_and_sweeps_stale_files() {
    let (d, s) = store();
    let md = d.path().join("md");
    fs::create_dir_all(md.join("LOW")).unwrap();
    fs::write(md.join("LOW/stale.md"), "old\n").unwrap();
    fs::write(md.join("keep.txt"), "not ours\n").unwrap();
    let out = collect(
        &s,
        &list_project_ids(&s),
        &ExportFilters { include_resolved: true, ..Default::default() },
    );
    let res = write_md_dir(&out.findings, &md).unwrap();
    assert_eq!(res.removed_stale, 1);
    let (mut got, mut want) = (Vec::new(), Vec::new());
    tree(&md, &md, &mut got);
    let exp = samples().join("expected/md-dir");
    tree(&exp, &exp, &mut want);
    assert_eq!(got, want);
}

#[test]
fn metrics_match() {
    let (_d, s) = store();
    let ids = list_project_ids(&s);
    let all: Vec<_> = ids
        .iter()
        .map(|id| get_metrics(id, &s.load_all_file_records(id).unwrap(), Severity::Low))
        .collect();
    assert_eq!(render_metrics(&all, "LOW", &Palette::ANSI) + "\n", expected("metrics.txt"));
    let one = vec![get_metrics("alpha", &s.load_all_file_records("alpha").unwrap(), sev("HIGH"))];
    assert_eq!(
        render_metrics(&one, "HIGH", &Palette::ANSI) + "\n",
        expected("metrics-alpha-high.txt")
    );
}
