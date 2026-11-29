// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C2's test contracts must produce C2's expected output. Each contract in
//! `testdata/` is linted with the flags its first line names, and the
//! rendered diagnostics are compared with the `.stderr` file beside it (no
//! file means no output), after the same normalisation C2's runner applies.
//! The C3 ports that fire on C2's test contracts (two on the pragma,
//! state-change-without-event, dead-code, misused-boolean,
//! unused-public-function and empty-block-in-function) are left out. misused-boolean reports three
//! lines of `BooleanCst.sol` (`if (false)`, `flag || true`,
//! `assigned && false`), as C3 does; unused-public-function reports the 95
//! public functions that no bare name refers to in six contracts run with
//! `--severity info` (`BooleanEqual.sol` 2, `InlineAssembly.sol` 12,
//! `Keccak256.sol` 7, `MixedCase.sol` 48, `UnsafeCheatcodes.sol` 12 and
//! `UnsafeTypecast.sol` 14), as C3 does; empty-block-in-function reports
//! the functions holding an empty block in the two of those with any
//! (`BooleanEqual.sol` 1, `MixedCase.sol` 50), as C3 does.

use std::path::{Path, PathBuf};

use isonomic_audit_sol::host::config::lint::Severity;
use isonomic_audit_sol::run::{Options, lint};

struct Flags {
    severity: Option<Vec<Severity>>,
    only: Option<Vec<String>>,
}

/// `//@compile-flags: --only-lint a b` and `--severity high med`. The EVM
/// version flag reaches the compiler, not the linter, and is skipped.
fn flags(source: &str) -> Flags {
    let mut out = Flags { severity: None, only: None };
    let Some(line) = source.lines().find_map(|l| l.strip_prefix("//@compile-flags:")) else {
        return out;
    };
    let mut current = "";
    for word in line.split_whitespace() {
        if let Some(flag) = word.strip_prefix("--") {
            current = flag;
            continue;
        }
        match current {
            "only-lint" => out.only.get_or_insert_with(Vec::new).push(word.to_owned()),
            "severity" => out
                .severity
                .get_or_insert_with(Vec::new)
                .push(word.parse().unwrap_or_else(|_| panic!("unknown severity {word}"))),
            "evm-version" => {}
            other => panic!("unknown flag --{other}"),
        }
    }
    out
}

/// The `rendered` text of each JSON diagnostic, with the checkout path and
/// the line and column numbers erased as C2's runner erases them.
fn rendered(json: &[u8], root: &Path) -> String {
    let positions = regex::Regex::new(r"\.(\w+):[0-9]+:[0-9]+(: [0-9]+:[0-9]+)?").unwrap();
    let mut out = String::new();
    for line in String::from_utf8_lossy(json).lines() {
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(v) => out.push_str(v["rendered"].as_str().unwrap_or_default()),
            Err(_) => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    let annotations = regex::Regex::new(r"\s*//(\[.*\])?~.*").unwrap();
    let out = out.replace(&root.display().to_string(), "ROOT");
    let out = positions.replace_all(&out, ".$1:LL:CC");
    annotations.replace_all(&out, "").into_owned()
}

#[test]
fn test_contracts_reproduce_the_expected_output() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let testdata = root.join("testdata");
    let mut contracts: Vec<PathBuf> = std::fs::read_dir(&testdata)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "sol"))
        .collect();
    contracts.sort();
    assert!(contracts.len() > 100, "the test contracts are missing");

    let mut failures = Vec::new();
    for contract in &contracts {
        let source = std::fs::read_to_string(contract).unwrap();
        let flags = flags(&source);
        let mut options = Options::new(testdata.clone());
        options.ui_testing = true;
        options.only = flags.only;
        options.exclude = [
            "push-zero-opcode",
            "unspecific-solidity-pragma",
            "state-change-without-event",
            "dead-code",
            "misused-boolean",
            "unused-public-function",
            "empty-block-in-function",
        ]
        .map(str::to_owned)
        .to_vec();
        if flags.severity.is_some() {
            options.severity = flags.severity;
        }
        let output = lint(std::slice::from_ref(contract), &options);
        let got = rendered(&output.json, &root);
        let want = std::fs::read_to_string(contract.with_extension("stderr")).unwrap_or_default();
        if got != want {
            let name = contract.file_name().unwrap().to_string_lossy().into_owned();
            if std::env::var_os("SOL_UI_DUMP").is_some() {
                let dir = root.join("../../target/sol-ui");
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join(format!("{name}.got")), &got).unwrap();
            }
            failures.push(format!("{name} (error: {:?})", output.error));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} differ:\n{}",
        failures.len(),
        contracts.len(),
        failures.join("\n")
    );
}
