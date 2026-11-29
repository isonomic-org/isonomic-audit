// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The ports that walk C3's per-contract call graph build each deployable
//! contract's graph once per run, not once per function, loop or pair of
//! function and contract (`docs/sol-c3-gap.md`). The library counts the
//! graphs it builds (`GRAPH_BUILDS`); this file holds a single test, so no
//! other test in the same process moves the count while it runs.

mod c3_common;

use c3_common::instances;
use isonomic_audit_sol::run::{Options, lint};
use isonomic_audit_sol::sol::c3::GRAPH_BUILDS;
use std::sync::atomic::Ordering;

/// Each port that builds the graphs, and how many of its instances the
/// project below holds.
const GRAPH_PASSES: &[(&str, usize)] = &[
    ("out-of-order-retryable", 300),
    ("state-change-without-event", 300),
    ("eth-send-unchecked-address", 300),
    ("loop-reaches-storage-write", 300),
];

/// Contracts in the project below that C3 builds a graph for: `Base` and
/// its sixty children.
const DEPLOYABLE: usize = 61;

#[test]
fn call_graphs_are_built_once_per_run() {
    let dir = std::env::temp_dir().join(format!("c3-graphs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut source = String::from(
        "pragma solidity 0.8.19;\ninterface I { function createRetryableTicket() external; }\ncontract Base {\n    uint x;\n    I i;\n",
    );
    for f in 0..300 {
        source.push_str(&format!(
            "    function f{f}(address a) external {{ x = {f}; i.createRetryableTicket(); g{f}(a); for (uint k; k < 1; k++) {{ x = k; }} }}\n    function g{f}(address a) internal {{ x = {f}; i.createRetryableTicket(); payable(a).transfer(1); }}\n"
        ));
    }
    source.push_str("}\n");
    for c in 0..60 {
        source.push_str(&format!("contract C{c} is Base {{}}\n"));
    }
    let file = dir.join("Many.sol");
    std::fs::write(&file, source).unwrap();
    let root = dir.canonicalize().unwrap();
    let mut failures = Vec::new();
    for &(id, want) in GRAPH_PASSES {
        let mut options = Options::new(root.clone());
        options.only = Some(vec![id.to_owned()]);
        let before = GRAPH_BUILDS.load(Ordering::Relaxed);
        let output = lint(std::slice::from_ref(&file), &options);
        let built = GRAPH_BUILDS.load(Ordering::Relaxed) - before;
        let got = instances(&output.json, &root, id).len();
        if output.error.is_some() || got != want || built != DEPLOYABLE {
            failures.push(format!(
                "{id}: {got} instances (want {want}), {built} graphs built (want {DEPLOYABLE}), {:?}",
                output.error
            ));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
