// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The entry-point listing against C5's script. `fixtures/entry-points/`
//! is listed by C5's `entry_points.py` at its pin; its output, committed
//! below, must come out line for line, apart from the listed difference:
//! a file C1 cannot parse is reported as skipped.

use std::fs;
use std::path::Path;

use isonomic_audit_sol::entry_points::{Source, entry_points, excluded, list, render, request};

/// C5's output for `src`, run from the fixture directory.
const C5_OUTPUT: &str = "\
src/Vault.sol:15: [abstract] Base.hook(address who) public virtual onlyOwner
src/Vault.sol:29: [library] Math.poke(uint256[] storage xs) public
src/Vault.sol:43: Vault.deposit(uint256 amount, address to) external payable nonReentrant(\"lock (a)\") returns (uint256 shares)
src/Vault.sol:56: Vault.withdraw(uint256 amount) public whenNotPaused onlyOwner
src/Vault.sol:60: Vault.pause() external override
src/Vault.sol:70: Vault.legacy()
src/Vault.sol:72: Vault.receive() external // ordinary function named receive, not the special receive function
src/Vault.sol:76: Vault.receive() external payable
src/Vault.sol:78: Vault.fallback(bytes calldata data) external returns (bytes memory)
# 9 entry point(s) in 1 of 2 .sol file(s)";

fn sources() -> Vec<Source> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/entry-points");
    ["src/Broken.sol", "src/Vault.sol", "src/interfaces/IThing.sol"]
        .iter()
        .filter(|p| !excluded(p))
        .map(|p| Source { path: (*p).into(), text: fs::read_to_string(dir.join(p)).unwrap() })
        .collect()
}

#[test]
fn listing_matches_c5() {
    let got = render(&list(&sources()), &[]);
    let want =
        format!("{}; 1 file(s) skipped\nskipped src/Broken.sol: cannot be parsed\n", C5_OUTPUT);
    assert_eq!(got, want);
}

#[test]
fn unread_files_are_counted_and_named() {
    let got = render(&[], &["src/A.sol: file too large".into()]);
    assert_eq!(
        got,
        "# 0 entry point(s) in 0 of 1 .sol file(s); 1 file(s) skipped\nskipped src/A.sol: file too large\n"
    );
}

#[test]
fn in_process_request_is_the_listing() {
    let s = sources();
    assert_eq!(request(None, &s).unwrap(), list(&s));
}

#[test]
fn hostile_sources_do_not_panic() {
    let deep = format!(
        "contract A {{ function f() external {{ {}{} }} }}",
        "(".repeat(5000),
        ")".repeat(5000)
    );
    assert_eq!(entry_points(&deep).unwrap_err(), "nesting too deep");
    for src in
        ["", "contract", "contract A {", "\u{0}\u{ffff}", "contract A { function () external {} }"]
    {
        let _ = entry_points(src);
    }
    let comments =
        "contract A {\n// function fake() external {}\n/* function f2() external {} */\n}";
    assert_eq!(entry_points(comments).unwrap(), vec![]);
}
