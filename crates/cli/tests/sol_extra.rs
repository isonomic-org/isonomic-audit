// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The C4 ports (`crates/sol-extra`) run in every scan the binary makes:
//! their lints land as candidates, a high-severity one fails the
//! direct-mode scan, and the inline suppression comment knows their IDs.

use std::fs;
use std::path::Path;

use assert_cmd::Command;

fn run(cwd: &Path, args: &[&str]) -> (i32, String) {
    let o = Command::cargo_bin("isonomic-audit")
        .unwrap()
        .current_dir(cwd)
        .env_remove("ISONOMIC_AUDIT_DATA_ROOT")
        .env("NO_COLOR", "1")
        .args(args)
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    (o.status.code().unwrap_or(-1), s)
}

const GATE: &str = "\
pragma solidity ^0.8.20;

contract Gate {
    address owner = msg.sender;

    function backdoor_withdraw(address payable to) external {
        require(msg.sender == owner);
        to.transfer(address(this).balance);
    }
}
";

fn repo(source: &str) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    fs::create_dir_all(d.path().join("src")).unwrap();
    fs::write(d.path().join("foundry.toml"), "[profile.default]\nsrc = \"src\"\n").unwrap();
    fs::write(d.path().join("src/Gate.sol"), source).unwrap();
    d
}

#[test]
fn a_port_lands_as_a_candidate_and_fails_the_direct_scan() {
    let d = repo(GATE);
    let (code, s) = run(d.path(), &["scan", "--project-id", "gate", "--root", "."]);
    assert_eq!(code, 0, "{s}");
    let rec =
        fs::read_to_string(d.path().join(".isonomic-audit/data/gate/files/src/Gate.sol.json"))
            .unwrap();
    let rec: serde_json::Value = serde_json::from_str(&rec).unwrap();
    let found: Vec<(&str, u64)> = rec["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["vulnSlug"].as_str().unwrap(), c["lineNumbers"][0].as_u64().unwrap()))
        .collect();
    assert!(found.contains(&("sol-backdoor", 6)), "{found:?}");

    let (code, s) = run(d.path(), &["scan", "--files", "src/Gate.sol"]);
    assert_eq!(code, 1, "{s}");
    assert!(s.contains("src/Gate.sol:6 backdoor"), "{s}");
}

#[test]
fn a_suppression_comment_names_a_port() {
    let marker = concat!("forge", "-lint:");
    let suppressed = GATE.replace(
        "    function backdoor_withdraw",
        &format!("    // {marker} disable-next-item(backdoor)\n    function backdoor_withdraw"),
    );
    let d = repo(&suppressed);
    let (code, s) = run(d.path(), &["scan", "--files", "src/Gate.sol"]);
    assert_eq!(code, 0, "{s}");
    assert!(!s.contains("backdoor"), "{s}");
}
