// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Whole-scan parity: `vectors/scan/<case>.json` holds R1's `scan()` at the pin
//! over the committed fixtures (`xtask/r1/scan-vectors.mts`). Our scan with
//! R1's matchers must give the same summary and the same candidates for
//! every record. On a mismatch our side is written to
//! `target/parity-ours/scan-<case>.json` for diffing against R1's details.
//! `ISONOMIC_AUDIT_SCAN_VECTORS` points the test at other vectors, such as
//! a local run with `--extra` over a real codebase (docs/parity.md).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use isonomic_audit_core::Num;
use isonomic_audit_core::paths::DataRoot;
use isonomic_audit_core::store::Store;
use isonomic_audit_scanner::matchers;
use isonomic_audit_scanner::scan::{ScanParams, scan};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn hash(s: &str) -> String {
    let d = Sha256::digest(s.as_bytes());
    d.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

fn num(n: &Num) -> Value {
    serde_json::to_value(n).unwrap()
}

#[test]
fn scan_matches_the_reference() {
    let path = std::env::var_os("ISONOMIC_AUDIT_SCAN_VECTORS")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo().join("crates/scanner/tests/vectors/scan"));
    let mut vectors: BTreeMap<String, Value> = BTreeMap::new();
    for e in std::fs::read_dir(&path).unwrap().flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "json") {
            let name = p.file_stem().unwrap().to_string_lossy().into_owned();
            vectors
                .insert(name, serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap());
        }
    }
    assert!(!vectors.is_empty(), "no vectors in {}", path.display());
    let all = matchers::r1::all();
    let every: Vec<String> = all.iter().map(|m| m.slug().to_owned()).collect();
    let mut failures = Vec::new();
    for (name, want) in &vectors {
        let root = repo().join("fixtures/scan").join(want["dir"].as_str().unwrap());
        let data = tempfile::tempdir().unwrap();
        let store = Store::new(DataRoot::new(data.path()));
        let id = format!("parity-{name}");
        let out = scan(
            &store,
            ScanParams {
                project_id: &id,
                root: &root,
                matchers: &all,
                analyzers: &[],
                matcher_slugs: want["all"].as_bool().unwrap().then_some(every.as_slice()),
                ignore_paths: None,
            },
            &mut |_| {},
        )
        .unwrap();
        let mut records = serde_json::Map::new();
        let mut full = serde_json::Map::new();
        let mut recs = store.load_all_file_records(&id).unwrap();
        recs.sort_by(|a, b| a.file_path.cmp(&b.file_path));
        for r in recs {
            let tuples: Vec<Value> = r
                .candidates
                .iter()
                .map(|c| {
                    json!([
                        c.vuln_slug,
                        c.line_numbers.iter().map(num).collect::<Vec<_>>(),
                        c.snippet,
                        c.matched_pattern
                    ])
                })
                .collect();
            let text = serde_json::to_string(&tuples).unwrap();
            records.insert(r.file_path.clone(), Value::String(hash(&text)));
            full.insert(r.file_path, Value::Array(tuples));
        }
        let stats: Vec<Value> = out
            .language_stats
            .iter()
            .map(|s| {
                json!({"language": s.language, "scannedFiles": s.scanned_files, "candidates": s.candidates,
                       "matchRate": serde_json::to_value(Num::from(s.match_rate)).unwrap()})
            })
            .collect();
        let got = json!({
            "dir": want["dir"],
            "all": want["all"],
            "tags": out.detected.tags,
            "activeMatchers": out.active_matchers,
            "skippedMatchers": out.skipped_matchers,
            "candidateCount": out.candidate_count,
            "languageStats": stats,
            "records": records,
        });
        if &got != want {
            let dir = repo().join("target/parity-ours");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join(format!("scan-{name}.json")),
                serde_json::to_string_pretty(&full).unwrap(),
            )
            .unwrap();
            for key in
                ["tags", "activeMatchers", "skippedMatchers", "candidateCount", "languageStats"]
            {
                if got[key] != want[key] {
                    failures.push(format!("{name}.{key}: ours {} vs R1 {}", got[key], want[key]));
                }
            }
            let (g, w) =
                (got["records"].as_object().unwrap(), want["records"].as_object().unwrap());
            for (k, v) in w {
                if g.get(k) != Some(v) {
                    failures.push(format!("{name}: record {k} differs or is missing"));
                }
            }
            for k in g.keys().filter(|k| !w.contains_key(*k)) {
                failures.push(format!("{name}: extra record {k}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} differences:\n{}", failures.len(), failures.join("\n"));
}
