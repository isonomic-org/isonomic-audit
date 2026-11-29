// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Solidity parity run (spec section 9, `docs/parity.md`). The
//! references were run at their pins over the fixture corpus in
//! `fixtures/sol/` by `cargo xtask parity-sol`, which wrote what each one
//! reports to `testdata-parity/<reference>.json`. Here the corpus is
//! scanned as `scan` scans it, every severity on, and the instances are
//! compared per detector: C2's lints with C2's output, the C3 ports with
//! C3's. Every difference must be listed, with its reason, in
//! `testdata-parity/allowed.json`, and every listed difference must still
//! occur. No reference, compiler or network is needed here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use isonomic_audit_core::registry::ProjectAnalyzer;
use isonomic_audit_sol::analyzer::{PREFIX, SolAnalyzer};
use isonomic_audit_sol::linter::Lint;
use isonomic_audit_sol::sol::c3;
use serde_json::Value;

/// (file, line), sorted; a line repeats when it is reported twice.
type Instances = Vec<(String, u64)>;

/// The references the parity run covers, and whether their output is
/// committed. A reference is pending while it cannot be run where the
/// output was last written; its file must not exist until it is run, and
/// then it must be taken off this list.
const REFERENCES: &[(&str, bool)] = &[("c2", false), ("c3", true)];

/// C3 detectors whose port goes by another ID (`xtask/c3/vendor.py`).
const RENAMED: &[(&str, &str)] =
    &[("costly-loop", "loop-reaches-storage-write"), ("empty-block", "empty-block-in-function")];

fn here() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn corpus() -> PathBuf {
    here().join("../../fixtures/sol").canonicalize().unwrap()
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(root, &path, out);
        } else {
            out.push(path.strip_prefix(root).unwrap().to_owned());
        }
    }
}

/// Our instances over the corpus, by lint ID, and the analyzer's notes.
fn ours() -> (BTreeMap<String, Instances>, Vec<String>) {
    let root = corpus();
    let mut files = Vec::new();
    walk(&root, &root, &mut files);
    files.sort();
    let all: Vec<String> =
        ["high", "med", "low", "info", "gas", "code-size"].iter().map(|s| (*s).into()).collect();
    let analyzer = SolAnalyzer::new(&all).unwrap();
    let mut out: BTreeMap<String, Instances> = BTreeMap::new();
    for (path, c) in analyzer.analyze(&root, &files) {
        let id = c.vuln_slug.strip_prefix(PREFIX).unwrap().to_owned();
        let file = path.to_string_lossy().replace('\\', "/");
        out.entry(id)
            .or_default()
            .push((file, c.line_numbers[0].to_string().parse::<u64>().unwrap()));
    }
    for v in out.values_mut() {
        v.sort();
    }
    (out, analyzer.notes())
}

/// A reference's committed output: detector -> instances.
fn reference(name: &str) -> Option<BTreeMap<String, Instances>> {
    let path = here().join("testdata-parity").join(format!("{name}.json"));
    let text = std::fs::read_to_string(path).ok()?;
    let v: Value = serde_json::from_str(&text).unwrap();
    let mut out = BTreeMap::new();
    for (detector, list) in v["instances"].as_object().unwrap() {
        let mut got: Instances = list
            .as_array()
            .unwrap()
            .iter()
            .map(|i| (i[0].as_str().unwrap().to_owned(), i[1].as_u64().unwrap()))
            .collect();
        got.sort();
        out.insert(detector.clone(), got);
    }
    Some(out)
}

/// One difference: (reference, detector, file, line, the side that has it).
type Difference = (String, String, String, u64, String);

fn allowed() -> BTreeMap<Difference, String> {
    let path = here().join("testdata-parity/allowed.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut out = BTreeMap::new();
    for d in v.as_array().unwrap() {
        let key = (
            d["reference"].as_str().unwrap().to_owned(),
            d["detector"].as_str().unwrap().to_owned(),
            d["file"].as_str().unwrap().to_owned(),
            d["line"].as_u64().unwrap(),
            d["side"].as_str().unwrap().to_owned(),
        );
        let why = d["why"].as_str().unwrap_or_default();
        assert!(!why.is_empty(), "{key:?} carries no reason");
        assert!(["ours", "reference"].contains(&key.4.as_str()), "{key:?}: side");
        assert!(out.insert(key.clone(), why.to_owned()).is_none(), "{key:?} listed twice");
    }
    out
}

/// The instances one side has and the other does not, counting repeats.
fn missing(from: &Instances, other: &Instances) -> Instances {
    let mut left = other.clone();
    let mut out = Vec::new();
    for i in from {
        match left.iter().position(|o| o == i) {
            Some(at) => {
                left.remove(at);
            }
            None => out.push(i.clone()),
        }
    }
    out
}

/// Our ID for each of a reference's detectors that we compare, and the
/// detectors of ours that answer to it.
fn compared(name: &str) -> BTreeMap<String, String> {
    let ports: BTreeSet<&str> = c3::REGISTERED_LINTS.iter().map(|l| l.id()).collect();
    match name {
        // Every lint of ours that is C2's own, under its own ID.
        "c2" => c2_ids(&ports).into_iter().map(|id| (id.clone(), id)).collect(),
        // Every C3 detector that is ported, under the port's ID.
        "c3" => ports
            .iter()
            .map(|id| {
                let c3 = RENAMED.iter().find(|(_, p)| p == id).map_or(*id, |(d, _)| *d);
                (c3.to_owned(), (*id).to_owned())
            })
            .collect(),
        other => panic!("unknown reference {other}"),
    }
}

/// C2's lint IDs, from its documentation in the copy.
fn c2_ids(ports: &BTreeSet<&str>) -> Vec<String> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(here().join("docs")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        if let Some(id) = name.strip_suffix(".md")
            && !id.starts_with(['_', 'R'])
            && !ports.contains(id)
        {
            out.push(id.to_owned());
        }
    }
    out
}

#[test]
fn the_corpus_is_linted_in_full() {
    let (found, notes) = ours();
    // The library is read for its imports and never linted; every source
    // gets the lints that need the whole program, with no note saying
    // otherwise; the one suppression comment is counted.
    assert_eq!(
        notes,
        [
            "2 Solidity file(s) are under a library directory and were not linted: \
             lib/tokens/src/IERC20.sol, lib/tokens/src/Owned.sol",
            "1 inline lint suppression comment(s) were honoured",
        ]
    );
    // The corpus is there to be reported on, by both C2's lints and the
    // C3 ports.
    let ports: BTreeSet<&str> = c3::REGISTERED_LINTS.iter().map(|l| l.id()).collect();
    let c2 = found.keys().filter(|id| !ports.contains(id.as_str())).count();
    let c3 = found.keys().filter(|id| ports.contains(id.as_str())).count();
    assert!(c2 >= 40 && c3 >= 15, "{c2} of C2's lints and {c3} ports fire: {found:?}");
}

#[test]
fn ours_match_each_reference_per_detector() {
    let (found, _) = ours();
    let allowed = allowed();
    let mut seen = BTreeSet::new();
    let mut failures = Vec::new();
    let mut runs = 0;
    for (name, pending) in REFERENCES {
        let Some(theirs) = reference(name) else {
            assert!(pending, "testdata-parity/{name}.json is missing: run cargo xtask parity-sol");
            continue;
        };
        assert!(!pending, "{name} has output now: take it off the pending list");
        runs += 1;
        for (detector, id) in compared(name) {
            let empty = Vec::new();
            let want = theirs.get(&detector).unwrap_or(&empty);
            let got = found.get(&id).unwrap_or(&empty);
            for (side, list) in [("reference", missing(want, got)), ("ours", missing(got, want))] {
                for (file, line) in list {
                    let key = ((*name).to_owned(), detector.clone(), file, line, side.to_owned());
                    if !allowed.contains_key(&key) {
                        failures.push(format!("{key:?}"));
                    }
                    seen.insert(key);
                }
            }
        }
    }
    assert!(runs > 0, "no reference output is committed");
    let stale: Vec<_> = allowed.keys().filter(|k| !seen.contains(*k)).collect();
    assert!(stale.is_empty(), "listed but no longer different: {stale:?}");
    assert!(
        failures.is_empty(),
        "{} differences not listed in testdata-parity/allowed.json:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
