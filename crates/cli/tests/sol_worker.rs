// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Solidity lint run in a process of its own, on Linux: it holds no
//! more memory than its limit, and it does not outlive the process that
//! started it.

#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn exe() -> PathBuf {
    assert_cmd::cargo::cargo_bin("isonomic-audit")
}

/// The exit status of the worker serving a request with this limit.
fn serve(memory_limit: Option<u64>) -> Option<i32> {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    std::fs::write(root.join("A.sol"), "pragma solidity ^0.8.20;\ncontract A {}\n").unwrap();
    let request = serde_json::json!({
        "root": root, "project": root, "files": [root.join("A.sol")], "severities": ["high"],
        "syntax": false, "memory_limit": memory_limit,
    });
    let mut child = Command::new(exe())
        .arg("sol-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(request.to_string().as_bytes()).unwrap();
    child.wait().unwrap().code()
}

#[test]
fn a_run_over_its_memory_limit_ends() {
    assert_eq!(serve(None), Some(0));
    assert_eq!(serve(Some(64 * 1024 * 1024 * 1024)), Some(0));
    // Any process holds more than a byte.
    assert_eq!(serve(Some(1)), Some(4));
}

/// Whether the process is gone, or a zombie no one has reaped yet.
fn gone(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_or(true, |stat| stat.rsplit_once(") ").is_some_and(|(_, rest)| rest.starts_with('Z')))
}

#[test]
fn a_run_ends_with_the_process_that_started_it() {
    // A parent that starts the worker, with a request that never comes,
    // says its pid and waits.
    let mut parent = Command::new("/bin/sh")
        .arg("-c")
        .arg("sleep 20 | \"$0\" sol-worker & echo $!; exec sleep 20")
        .arg(exe())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(parent.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let worker: u32 = line.trim().parse().unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(!gone(worker), "the worker waits for its request");
    parent.kill().unwrap();
    parent.wait().unwrap();
    let started = Instant::now();
    while !gone(worker) && started.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(gone(worker), "the worker outlived its parent");
}
