// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Glob parity: every pattern R1's scanner uses, plus edge cases, matched
//! against a path table by R1's own glob library at the pin
//! (`xtask/r1/glob-vectors.mts`). Ours must agree on every bit.

use isonomic_audit_scanner::glob::Glob;
use serde_json::Value;

fn check(file: &str, dot: bool) {
    let raw =
        std::fs::read_to_string(format!("{}/tests/vectors/{file}", env!("CARGO_MANIFEST_DIR")))
            .unwrap();
    let v: Value = serde_json::from_str(&raw).unwrap();
    let paths: Vec<&str> =
        v["paths"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
    let mut failures = Vec::new();
    for case in v["cases"].as_array().unwrap() {
        let pattern = case[0].as_str().unwrap();
        let hex = case[1].as_str().unwrap();
        let bits: Vec<bool> = hex
            .chars()
            .flat_map(|c| {
                let n = c.to_digit(16).unwrap();
                (0..4).rev().map(move |i| n >> i & 1 == 1)
            })
            .collect();
        let glob = match Glob::new(pattern, dot) {
            Ok(g) => g,
            Err(e) => {
                failures.push(format!("{pattern}: {e}"));
                continue;
            }
        };
        for (i, path) in paths.iter().enumerate() {
            let got = glob.is_match(path);
            if got != bits[i] {
                failures.push(format!("{pattern} vs {path:?}: want {}, got {got}", bits[i]));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} mismatches (dot={dot}):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn globs_match_r1_without_dot() {
    check("glob-nodot.json", false);
}

#[test]
fn globs_match_r1_with_dot() {
    check("glob-dot.json", true);
}
