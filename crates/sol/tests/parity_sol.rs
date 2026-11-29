// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Solidity parity run (spec section 9, `docs/parity.md`). The
//! references were run at their pins over the fixture corpus in
//! `fixtures/sol/` by `cargo xtask parity-sol`, which wrote what each one
//! reports to `testdata-parity/<reference>.json`. Here the corpus is
//! scanned as `scan` scans it, every severity on, and the instances are
//! compared per detector: C2's lints with C2's output, the C3 ports with
//! C3's. Every detector a reference reports is compared or listed as not
//! compared, with its reason, in `testdata-parity/allowed.json`; every
//! difference is listed there with its reason and the number of instances
//! it covers; and every entry there must still apply, at that count. No
//! reference, compiler or network is needed here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use isonomic_audit_core::registry::ProjectAnalyzer;
use isonomic_audit_sol::analyzer::{PREFIX, SolAnalyzer};
use isonomic_audit_sol::linter::Lint;
use isonomic_audit_sol::sol::{SolLint, c3};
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

/// What `allowed.json` lists: differences with the number of instances
/// each covers, and the reference detectors that are not compared.
#[derive(Default)]
struct Allowed {
    differences: BTreeMap<Difference, u64>,
    not_compared: BTreeSet<(String, String)>,
}

fn allowed() -> Allowed {
    let path = here().join("testdata-parity/allowed.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut out = Allowed::default();
    let why =
        |d: &Value| assert!(!d["why"].as_str().unwrap_or_default().is_empty(), "{d}: no reason");
    for d in v["differences"].as_array().unwrap() {
        why(d);
        let key = (
            d["reference"].as_str().unwrap().to_owned(),
            d["detector"].as_str().unwrap().to_owned(),
            d["file"].as_str().unwrap().to_owned(),
            d["line"].as_u64().unwrap(),
            d["side"].as_str().unwrap().to_owned(),
        );
        let count = d["count"].as_u64().unwrap();
        assert!(count > 0, "{key:?}: count");
        assert!(["ours", "reference"].contains(&key.4.as_str()), "{key:?}: side");
        assert!(out.differences.insert(key.clone(), count).is_none(), "{key:?} listed twice");
    }
    for d in v["notCompared"].as_array().unwrap() {
        why(d);
        let key = (
            d["reference"].as_str().unwrap().to_owned(),
            d["detector"].as_str().unwrap().to_owned(),
        );
        assert!(out.not_compared.insert(key.clone()), "{key:?} listed twice");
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

fn ports() -> BTreeSet<&'static str> {
    c3::REGISTERED_LINTS.iter().map(|l| l.id()).collect()
}

/// Our ID for one of a reference's detectors, when we have it: for C2 a
/// lint of ours that is not a C3 port, for C3 a port (under its own ID
/// where it has one).
fn our_id(name: &str, detector: &str) -> Option<String> {
    let ports = ports();
    match name {
        "c2" => (detector.parse::<SolLint>().is_ok() && !ports.contains(detector))
            .then(|| detector.to_owned()),
        "c3" => {
            let id = RENAMED.iter().find(|(d, _)| *d == detector).map_or(detector, |(_, p)| *p);
            ports.contains(id).then(|| id.to_owned())
        }
        other => panic!("unknown reference {other}"),
    }
}

/// The reference detector one of our IDs answers to, when it answers to
/// this reference at all.
fn their_id(name: &str, id: &str) -> Option<String> {
    let ports = ports();
    match name {
        "c2" => (!ports.contains(id)).then(|| id.to_owned()),
        "c3" => ports
            .contains(id)
            .then(|| RENAMED.iter().find(|(_, p)| *p == id).map_or(id, |(d, _)| *d).to_owned()),
        other => panic!("unknown reference {other}"),
    }
}

/// Compares one reference's output with ours. Returns the failures, and
/// marks in `used` the entries of `allowed` that applied.
fn check(
    name: &str,
    theirs: &BTreeMap<String, Instances>,
    found: &BTreeMap<String, Instances>,
    allowed: &Allowed,
    used: &mut (BTreeSet<Difference>, BTreeSet<(String, String)>),
) -> Vec<String> {
    let mut failures = Vec::new();
    // (reference detector, our ID): every detector the reference reports,
    // and every one of ours that answers to it.
    let mut pairs = BTreeSet::new();
    for detector in theirs.keys() {
        match our_id(name, detector) {
            Some(id) => {
                pairs.insert((detector.clone(), id));
            }
            None => {
                let key = (name.to_owned(), detector.clone());
                if allowed.not_compared.contains(&key) {
                    used.1.insert(key);
                } else {
                    failures.push(format!(
                        "{name} reports {detector}, which is neither ours nor listed as not compared"
                    ));
                }
            }
        }
    }
    for id in found.keys() {
        if let Some(detector) = their_id(name, id) {
            pairs.insert((detector, id.clone()));
        }
    }
    let empty = Vec::new();
    for (detector, id) in pairs {
        let want = theirs.get(&detector).unwrap_or(&empty);
        let got = found.get(&id).unwrap_or(&empty);
        for (side, list) in [("reference", missing(want, got)), ("ours", missing(got, want))] {
            let mut counts: BTreeMap<(String, u64), u64> = BTreeMap::new();
            for i in list {
                *counts.entry(i).or_default() += 1;
            }
            for ((file, line), count) in counts {
                let key = (name.to_owned(), detector.clone(), file, line, side.to_owned());
                match allowed.differences.get(&key) {
                    Some(listed) if *listed == count => {}
                    Some(listed) => {
                        failures.push(format!("{key:?}: {count} instances, {listed} listed"))
                    }
                    None => failures.push(format!("{key:?}: {count} instances, not listed")),
                }
                used.0.insert(key);
            }
        }
    }
    failures
}

/// The entries of `allowed` for `references` that did not apply.
fn stale(
    allowed: &Allowed,
    used: &(BTreeSet<Difference>, BTreeSet<(String, String)>),
) -> Vec<String> {
    let mut out: Vec<String> = allowed
        .differences
        .keys()
        .filter(|k| !used.0.contains(*k))
        .map(|k| format!("listed but not a difference: {k:?}"))
        .collect();
    out.extend(
        allowed
            .not_compared
            .iter()
            .filter(|k| !used.1.contains(*k))
            .map(|k| format!("listed as not compared but not reported, or compared: {k:?}")),
    );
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
    let ports = ports();
    let c2 = found.keys().filter(|id| !ports.contains(id.as_str())).count();
    let c3 = found.keys().filter(|id| ports.contains(id.as_str())).count();
    assert!(c2 >= 40 && c3 >= 15, "{c2} of C2's lints and {c3} ports fire: {found:?}");
}

#[test]
fn ours_match_each_reference_per_detector() {
    let (found, _) = ours();
    let allowed = allowed();
    let mut used = Default::default();
    let mut failures = Vec::new();
    let mut runs = 0;
    for (name, pending) in REFERENCES {
        let Some(theirs) = reference(name) else {
            assert!(pending, "testdata-parity/{name}.json is missing: run cargo xtask parity-sol");
            continue;
        };
        assert!(!pending, "{name} has output now: take it off the pending list");
        runs += 1;
        failures.extend(check(name, &theirs, &found, &allowed, &mut used));
    }
    assert!(runs > 0, "no reference output is committed");
    failures.extend(stale(&allowed, &used));
    assert!(
        failures.is_empty(),
        "{} problems with testdata-parity/allowed.json:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The checks themselves, on made-up output: a detector we do not have,
/// a repeat beyond the listed count, and entries that no longer apply.
#[test]
fn the_comparison_catches_what_it_should() {
    let at = |f: &str, l: u64, n: usize| vec![(f.to_owned(), l); n];
    let ours: BTreeMap<String, Instances> =
        [("boolean-cst".to_owned(), at("a.sol", 3, 1))].into_iter().collect();
    let run = |theirs: &BTreeMap<String, Instances>, allowed: &Allowed| {
        let mut used = Default::default();
        let mut out = check("c2", theirs, &ours, allowed, &mut used);
        out.extend(stale(allowed, &used));
        out
    };
    let same = ours.clone();
    assert!(run(&same, &Allowed::default()).is_empty());

    // A reference detector that is not ours, also under a port's ID.
    for unknown in ["made-up-lint", "yul-return"] {
        let mut theirs = same.clone();
        theirs.insert(unknown.to_owned(), at("a.sol", 1, 1));
        let failures = run(&theirs, &Allowed::default());
        assert_eq!(failures.len(), 1, "{failures:?}");
        let mut listed = Allowed::default();
        listed.not_compared.insert(("c2".to_owned(), unknown.to_owned()));
        assert!(run(&theirs, &listed).is_empty());
        assert_eq!(run(&same, &listed).len(), 1, "a stale not-compared entry");
    }

    // One listed repeat covers one instance, not more.
    let mut listed = Allowed::default();
    let key = ("c2".into(), "boolean-cst".into(), "a.sol".into(), 3, "reference".into());
    listed.differences.insert(key, 1);
    for (n, ok) in [(1, false), (2, true), (3, false), (5, false)] {
        let theirs: BTreeMap<String, Instances> =
            [("boolean-cst".to_owned(), at("a.sol", 3, n))].into_iter().collect();
        assert_eq!(run(&theirs, &listed).is_empty(), ok, "{n} instances");
    }

    // A lint of ours the reference does not report is a difference too.
    let failures = run(&BTreeMap::new(), &Allowed::default());
    assert_eq!(failures.len(), 1, "{failures:?}");
}
