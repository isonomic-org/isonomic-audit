// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `sol_entry_points` (spec 5.10): the listing for a file, a directory and
//! the root; C5's skipped paths; argument validation; and the jail, with a
//! contract outside the root that must never be listed.

use std::fs;
use std::path::Path;

use isonomic_audit_agent::tools::{Caps, ToolBox};
use serde_json::json;

const CANARY: &str = "CanaryOutsideTheRoot";

fn write(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

struct Tree {
    _dir: tempfile::TempDir,
    root: std::path::PathBuf,
}

fn tree() -> Tree {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let outside = dir.path().join("outside");
    write(
        &outside,
        "Out.sol",
        &format!("contract {CANARY} {{ function steal() external {{}} }}\n"),
    );
    write(
        &root,
        "src/Sale.sol",
        "pragma solidity ^0.8.20;\ncontract Sale {\n    function buy(uint256 n)\n        external\n        payable\n    {}\n    function price() external view returns (uint256) { return 1; }\n}\n",
    );
    write(&root, "src/lib/Fees.sol", "library Fees {\n    function take() public {}\n}\n");
    write(&root, "src/interfaces/ISale.sol", "contract ISaleImpl { function x() external {} }\n");
    write(&root, "test/mock/MockToken.sol", "contract MockToken { function mint() external {} }\n");
    write(&root, "src/app.ts", "export {};\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(outside.join("Out.sol"), root.join("src/Linked.sol")).unwrap();
        symlink(&outside, root.join("out")).unwrap();
    }
    Tree { _dir: dir, root }
}

fn call(t: &Tree, input: serde_json::Value) -> (String, bool) {
    let out = ToolBox::new(&t.root, Caps::default()).unwrap().call("sol_entry_points", &input);
    assert!(!out.text.contains(CANARY), "the canary leaked: {}", out.text);
    (out.text, out.is_error)
}

#[test]
fn lists_a_file_a_directory_and_the_root() {
    let t = tree();
    let (text, err) = call(&t, json!({"path": "src/Sale.sol"}));
    assert!(!err);
    assert_eq!(
        text,
        "src/Sale.sol:3: Sale.buy(uint256 n) external payable\n# 1 entry point(s) in 1 of 1 .sol file(s)\n"
    );
    let (text, _) = call(&t, json!({"path": "src/lib"}));
    assert!(text.starts_with("src/lib/Fees.sol:2: [library] Fees.take() public\n"), "{text}");
    let (text, _) = call(&t, json!({}));
    assert!(text.contains("Sale.buy") && text.contains("Fees.take"), "{text}");
    assert!(!text.contains("ISaleImpl") && !text.contains("MockToken"), "C5's skipped paths");
    assert!(!text.contains("price"), "view functions are not entry points");
}

#[test]
fn a_link_out_of_the_root_is_skipped() {
    let t = tree();
    let (text, _) = call(&t, json!({"path": "src"}));
    assert!(text.ends_with("# 2 entry point(s) in 2 of 2 .sol file(s)\n"), "{text}");
    if cfg!(unix) {
        let (text, err) = call(&t, json!({"path": "src/Linked.sol"}));
        assert!(err && text.contains("outside the project root"), "{text}");
    }
}

#[test]
fn refusals() {
    let t = tree();
    let outside = t.root.parent().unwrap().join("outside/Out.sol").display().to_string();
    for input in [
        json!({"path": "../outside/Out.sol"}),
        json!({"path": outside}),
        json!({"path": "out/Out.sol"}),
        json!({"path": "out"}),
        json!({"path": ".git"}),
        json!({"path": "missing"}),
        json!({"path": 3}),
        json!({"path": "src", "extra": true}),
    ] {
        let (text, err) = call(&t, input.clone());
        assert!(err, "{input} -> {text}");
    }
    let (text, err) = call(&t, json!({"path": "test/mock"}));
    assert!(!err);
    assert!(text.starts_with("no .sol files under test/mock"), "{text}");
}

#[test]
fn a_file_that_does_not_parse_is_named() {
    let t = tree();
    write(&t.root, "src/Bad.sol", "contract Bad { function f( external {}\n");
    let (text, err) = call(&t, json!({"path": "src/Bad.sol"}));
    assert!(!err);
    assert!(text.ends_with("skipped src/Bad.sol: cannot be parsed\n"), "{text}");
}
