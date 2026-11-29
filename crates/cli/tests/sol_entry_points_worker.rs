// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `sol_entry_points` parsing in a process of its own: the executable
//! serves the request, the tool gives the same listing through it as in
//! process, and a request it cannot read ends with an error status.

use std::io::Write;
use std::process::{Command, Stdio};

use isonomic_audit_agent::tools::{Caps, ToolBox};
use isonomic_audit_sol::entry_points::{ARGUMENT, Source, list, request};
use serde_json::json;

fn exe() -> std::path::PathBuf {
    assert_cmd::cargo::cargo_bin("isonomic-audit")
}

const SALE: &str = "contract Sale {\n    function buy() external payable {}\n}\n";

#[test]
fn the_worker_lists_as_in_process() {
    let sources = vec![Source { path: "src/Sale.sol".into(), text: SALE.into() }];
    let worker = request(Some(&exe()), &sources).unwrap();
    assert_eq!(worker, list(&sources));
    assert_eq!(worker[0].entries[0].text, "Sale.buy() external payable");
}

#[test]
fn the_tool_uses_the_worker() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("src")).unwrap();
    std::fs::write(d.path().join("src/Sale.sol"), SALE).unwrap();
    let plain = ToolBox::new(d.path(), Caps::default()).unwrap();
    let isolated = plain.clone().with_sol_worker(Some(exe()));
    let input = json!({"path": "src"});
    let (a, b) =
        (plain.call("sol_entry_points", &input), isolated.call("sol_entry_points", &input));
    assert!(!a.is_error, "{}", a.text);
    assert_eq!(a, b);
}

#[test]
fn an_unreadable_request_fails() {
    let mut child = Command::new(exe())
        .arg(ARGUMENT)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"not json").unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(2));
}
