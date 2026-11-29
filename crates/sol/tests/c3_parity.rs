// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The C3 ports must report what C3 reports on its own test contracts
//! (`docs/sol-c3-gap.md`). `testdata-c3/cases.json`, written by
//! `xtask/c3/vendor.py`, lists each of C3's unit tests: the contracts it
//! loads and the instances (file and line) C3 reports in them. Each case is
//! linted as a scan lints it, with every lint of every severity on, and a
//! run that fails (an import that does not resolve, an error in the
//! analysis) falls back to the syntax-level lints; then the detector's own
//! instances are compared.

use std::path::PathBuf;

use isonomic_audit_sol::host::config::lint::Severity;
use isonomic_audit_sol::run::{Options, lint, lint_syntax};

/// Every instance of `id`, as sorted (file, line) pairs; a line may repeat,
/// since C3's tests assert counts.
fn instances(json: &[u8], root: &std::path::Path, id: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(json).lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        if v["code"]["code"].as_str() != Some(id) {
            continue;
        }
        let spans = v["spans"].as_array().cloned().unwrap_or_default();
        let Some(span) = spans.iter().find(|s| s["is_primary"].as_bool() == Some(true)) else {
            continue;
        };
        let file = span["file_name"].as_str().unwrap_or_default();
        let file = PathBuf::from(file);
        // Paths come relative to the working directory or absolute.
        let file = file
            .strip_prefix(root)
            .or_else(|_| file.strip_prefix("testdata-c3"))
            .unwrap_or(&file)
            .to_string_lossy()
            .into_owned();
        out.push((file, span["line_start"].as_u64().unwrap_or_default()));
    }
    out.sort();
    out
}

#[test]
fn ports_report_what_c3_reports() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata-c3");
    let root = root.canonicalize().unwrap();
    let cases: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("cases.json")).unwrap()).unwrap();
    let cases = cases.as_array().unwrap();
    assert!(!cases.is_empty());

    let mut failures = Vec::new();
    for case in cases {
        let id = case["detector"].as_str().unwrap();
        let files: Vec<PathBuf> = case["contracts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| root.join(c.as_str().unwrap()))
            .collect();
        let mut want: Vec<(String, u64)> = case["expect"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e[0].as_str().unwrap().to_owned(), e[1].as_u64().unwrap()))
            .collect();
        want.sort();
        let mut options = Options::new(root.clone());
        options.severity = Some(vec![
            Severity::High,
            Severity::Med,
            Severity::Low,
            Severity::Info,
            Severity::Gas,
            Severity::CodeSize,
        ]);
        let mut output = lint(&files, &options);
        if output.error.is_some() {
            output = lint_syntax(&files, &options);
        }
        let got = instances(&output.json, &root, id);
        if got != want {
            failures.push(format!(
                "{id} on {files:?}: want {want:?}, got {got:?} ({:?})",
                output.error
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

/// Cases from review, beyond C3's own tests: lines where C3 reports (or
/// does not) and the port must agree.
#[test]
fn review_cases() {
    let dir = std::env::temp_dir().join(format!("c3-review-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cases: &[(&str, &str, &str, &[u64])] = &[
        (
            "OldCtor.sol",
            "pragma solidity ^0.4.20;\ncontract H {\n    function H() public {\n        function() internal g;\n    }\n}\n",
            "function-pointer-in-constructor",
            &[4],
        ),
        (
            "ArrayParam.sol",
            "pragma solidity ^0.4.24;\ncontract A {\n    constructor(function() internal[] fs) public {}\n}\n",
            "function-pointer-in-constructor",
            &[3],
        ),
        (
            "FnTypeParam.sol",
            "pragma solidity ^0.4.24;\ncontract P {\n    uint x;\n    function f() public {\n        x = 1;\n        function(uint x) internal g;\n    }\n}\n",
            "pre-declared-local-variable-usage",
            &[],
        ),
        (
            "FnTypeArray.sol",
            "pragma solidity ^0.4.24;\ncontract P {\n    uint x;\n    function f() public {\n        x = 1;\n        function(uint x) internal[] g;\n    }\n}\n",
            "pre-declared-local-variable-usage",
            &[],
        ),
        (
            "FnTypeMapping.sol",
            "pragma solidity ^0.4.24;\ncontract P {\n    uint x;\n    mapping(uint => function(uint x) internal) m;\n    function f() public {\n        x = 1;\n        mapping(uint => function(uint x) internal) storage n = m;\n    }\n}\n",
            "pre-declared-local-variable-usage",
            &[],
        ),
        (
            "StoragePointerArg.sol",
            "pragma solidity 0.8.19;\ncontract S {\n    uint[1] a;\n    function f() external {\n        uint[1] storage p = a;\n        g(p);\n        g(a);\n    }\n    function g(uint[1] memory x) internal pure {}\n}\n",
            "storage-array-memory-edit",
            &[7],
        ),
        // C3's call graph starts from every function the entry names, a member call too, but follows only bare-name calls past that.
        (
            "ThisCall.sol",
            "pragma solidity ^0.4.24;\ncontract V {\n    uint x;\n    function a() public view returns (uint) { return this.g(); }\n    function b() public view returns (uint) { return inner(); }\n    function inner() internal returns (uint) { return this.g(); }\n    function g() public returns (uint) { x = 1; return 1; }\n}\n",
            "constant-function-changes-state",
            &[4],
        ),
        (
            "LibraryCall.sol",
            "pragma solidity ^0.4.24;\nlibrary L {\n    function f() internal pure returns (uint r) { assembly { r := 1 } }\n}\ncontract A {\n    function a() public pure returns (uint) { return L.f(); }\n    function b() public pure returns (uint) { return inner(); }\n    function inner() internal pure returns (uint) { return L.f(); }\n}\n",
            "constant-function-contains-assembly",
            &[6],
        ),
        (
            "SuperCall.sol",
            "pragma solidity ^0.4.24;\ncontract B {\n    function f() internal pure returns (uint r) { assembly { r := 1 } }\n}\ncontract A is B {\n    function a() public pure returns (uint) { return super.f(); }\n    function b() public pure returns (uint) { return inner(); }\n    function inner() internal pure returns (uint) { return super.f(); }\n}\n",
            "constant-function-contains-assembly",
            &[6],
        ),
        (
            "InitThroughMember.sol",
            "pragma solidity 0.8.19;\ncontract Base {\n    uint public x;\n    constructor() { x = 5; }\n    function read() public view returns (uint) { return x; }\n}\ncontract Child is Base {\n    uint public y = this.read();\n    uint public z = getX();\n    function getX() internal view returns (uint) { return this.read(); }\n}\n",
            "state-variable-init-order",
            &[8],
        ),
        (
            "CallResults.sol",
            "pragma solidity 0.8.19;\ncontract S {\n    struct T { uint[] arr; }\n    T s;\n    uint[] a;\n    function f(bool c) external {\n        h(getRef());\n        h(c ? a : s.arr);\n        h(s.arr);\n        h((a));\n    }\n    function getRef() internal view returns (uint[] storage) { return a; }\n    function h(uint[] memory) internal pure {}\n}\n",
            "storage-array-memory-edit",
            &[9, 10],
        ),
        (
            "LengthOfCall.sol",
            "pragma solidity ^0.4.24;\ncontract D {\n    uint[] a;\n    function f() public {\n        getRef().length = 0;\n        a.length = 1;\n    }\n    function getRef() internal view returns (uint[] storage) { return a; }\n}\n",
            "dynamic-array-length-assignment",
            &[6],
        ),
        ("PushExact.sol", "pragma solidity 0.8.24;\ncontract A {}\n", "push-zero-opcode", &[]),
        (
            "PushBelow.sol",
            "pragma solidity >=0.8.0 <0.8.20;\ncontract A {}\n",
            "push-zero-opcode",
            &[1],
        ),
        (
            "PushOr.sol",
            "pragma solidity ^0.7.0 || ^0.8.0;\ncontract A {}\n",
            "push-zero-opcode",
            &[],
        ),
        (
            "Tilde.sol",
            "pragma solidity ~0.8.0;\ncontract A {}\n",
            "unspecific-solidity-pragma",
            &[],
        ),
        (
            "Hyphen.sol",
            "pragma solidity 0.8.0 - 0.8.20;\ncontract A {}\n",
            "unspecific-solidity-pragma",
            &[],
        ),
        (
            "WithLibrary.sol",
            "pragma solidity ^0.8.0;\nlibrary L {}\ncontract A {}\n",
            "unspecific-solidity-pragma",
            &[],
        ),
        (
            "Caret.sol",
            "pragma solidity ^0.8.0;\ncontract A {}\n",
            "unspecific-solidity-pragma",
            &[1],
        ),
    ];
    let mut failures = Vec::new();
    for (name, source, id, want) in cases {
        let file = dir.join(name);
        std::fs::write(&file, source).unwrap();
        let mut options = Options::new(dir.canonicalize().unwrap());
        options.severity = Some(vec![Severity::High, Severity::Med, Severity::Low, Severity::Info]);
        let mut output = lint(std::slice::from_ref(&file), &options);
        if output.error.is_some() {
            output = lint_syntax(&[file], &options);
        }
        let root = dir.canonicalize().unwrap();
        let got: Vec<u64> =
            instances(&output.json, &root, id).into_iter().map(|(_, l)| l).collect();
        if got != *want {
            failures.push(format!("{id} on {name}: want {want:?}, got {got:?}"));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
