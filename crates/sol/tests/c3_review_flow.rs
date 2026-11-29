// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Cases from review for the C3 ports of control flow and hygiene
//! (`docs/sol-c3-gap.md`, PR 4), beyond C3's own tests in `c3_parity.rs`,
//! and a guard on how often the call graphs are built.

mod c3_common;

use c3_common::{Case, check, instances};
use isonomic_audit_sol::host::config::lint::Severity;
use isonomic_audit_sol::run::{Options, lint};

/// Lines where C3 reports (or does not) and the port must agree, each read
/// from C3's source.
#[test]
fn review_cases() {
    let dir = std::env::temp_dir().join(format!("c3-review-flow-{}", std::process::id()));
    let cases: &[Case<'_>] = &[
        // Every Yul call named `return`, in a Yul function, branch or loop too; `returndatacopy` and a Solidity `return` are not.
        (
            "YulReturnPlaces.sol",
            "pragma solidity 0.8.19;\ncontract Y {\n    function f() external pure returns (uint) {\n        assembly {\n            function g() { return(0, 0) }\n            if 1 { return(0, 0) }\n            for { let i := 0 } lt(i, 1) { i := add(i, 1) } { return(0, 0) }\n            switch 1 case 0 { return(0, 0) } default { returndatacopy(0, 0, 0) }\n        }\n        return 1;\n    }\n}\n",
            "yul-return",
            &[5, 6, 7, 8],
        ),
        // A compiler before 0.6 gives no Yul in its AST, so C3 sees no call there.
        (
            "YulReturnOld.sol",
            "pragma solidity ^0.5.0;\ncontract Y {\n    function f() external pure {\n        assembly { return(0, 0) }\n    }\n}\n",
            "yul-return",
            &[],
        ),
        // Paths as C3's control flow graph runs them: a loop does not count its placeholder twice, `break` leaves the loop, `continue` goes back to the condition, `return` ends the body, `revert()` does not, and a `try` clause is not looked into.
        (
            "Placeholders.sol",
            "pragma solidity 0.8.19;\ncontract M {\n    function g() external {}\n    modifier inLoop(bool c) { while (c) { _; } }\n    modifier afterLoop(uint n) { for (uint i; i < n; i++) { _; } _; }\n    modifier branches(bool c) { if (c) { _; } else { _; } }\n    modifier afterReturn() { _; return; _; }\n    modifier afterBreak(bool c) { while (c) { _; break; } _; }\n    modifier afterRevert() { _; revert(); _; }\n    modifier inTry() { try this.g() { _; } catch {} _; }\n    modifier doLoop(bool c) { do { _; } while (c); }\n    modifier viaContinue(bool c) { while (c) { if (c) { _; continue; } return; } _; }\n}\n",
            "multiple-placeholders",
            &[5, 8, 9, 12],
        ),
        // Writes are summed over what the call graph visits, modifiers and internal callees included, and so are emits; an external call (`this.set()`) is not followed.
        (
            "Silent.sol",
            "pragma solidity 0.8.19;\ncontract S {\n    struct T { uint x; }\n    uint x;\n    T t;\n    event E();\n    modifier writes() { x = 1; _; }\n    modifier emits() { emit E(); _; }\n    function viaCallee() external { set(); }\n    function viaModifier() external writes {}\n    function emitInCallee() external { x = 2; say(); }\n    function emitInModifier() external emits { x = 3; }\n    function viaThis() external { this.set2(); }\n    function set2() external { x = 4; }\n    function pointer() external { T storage p = t; p.x = 1; }\n    function read() external view returns (uint) { return x; }\n    receive() external payable { x = 5; }\n    constructor() { x = 6; }\n    function set() internal { x = 7; }\n    function say() internal { emit E(); }\n}\n",
            "state-change-without-event",
            &[9, 10, 14, 15, 17],
        ),
        // Each deployable contract's graph holds its own overrides: `go` emits through Child's `hook` but not through Base's, and Base is deployable too. A function only an abstract contract holds is in no graph.
        (
            "SilentGraphs.sol",
            "pragma solidity 0.8.19;\ncontract Base {\n    uint x;\n    event E();\n    function go() external { x = 1; hook(); }\n    function hook() internal virtual {}\n}\ncontract Child is Base {\n    function hook() internal override { emit E(); }\n}\nabstract contract A {\n    uint y;\n    function only() external { y = 1; }\n}\n",
            "state-change-without-event",
            &[5],
        ),
        // With the base abstract, the only graph is Child's, where `go` reaches the emit.
        (
            "SilentAbstractBase.sol",
            "pragma solidity 0.8.19;\nabstract contract Base {\n    uint x;\n    event E();\n    function go() external { x = 1; hook(); }\n    function hook() internal virtual {}\n}\ncontract Child is Base {\n    function hook() internal override { emit E(); }\n}\n",
            "state-change-without-event",
            &[],
        ),
        // Only identifiers count: a function used only as `super.f()` or `C.f()` is dead, one used as a value, in a modifier argument, a state variable's initializer or a base constructor argument is not; the overload a call selects is the one used; private and override functions are not checked.
        (
            "Dead.sol",
            "pragma solidity 0.8.19;\ncontract P {\n    constructor(uint) {}\n    function viaSuper() internal virtual {}\n    function viaQualified() internal {}\n    function baseArg() internal pure returns (uint) { return 1; }\n}\ncontract D is P {\n    uint s = init();\n    constructor() P(helper2()) {}\n    function() internal ptr = asValue;\n    function asValue() internal {}\n    function init() internal pure returns (uint) { return 1; }\n    function inModifier() internal pure returns (uint) { return 1; }\n    function helper2() internal pure returns (uint) { return baseArg(); }\n    function over(uint) internal {}\n    function over(address) internal {}\n    function priv() private {}\n    function viaSuper() internal override { super.viaSuper(); P.viaQualified(); }\n    modifier m(uint) { _; }\n    function run() external m(inModifier()) { over(1); }\n    function unused() internal {}\n}\n",
            "dead-code",
            &[4, 5, 17, 22],
        ),
        // Only a bare name directly in a block: not in `unchecked`, not an unbraced `if` or loop body, not parenthesized, not a member or index; a `try` clause's block counts.
        (
            "Redundant.sol",
            "pragma solidity 0.8.19;\ncontract R {\n    uint x;\n    uint[] a;\n    function g() external {}\n    function f(bool c) external {\n        x;\n        this;\n        (x);\n        unchecked { x; }\n        if (c) x;\n        if (c) { x; }\n        for (uint i; i < 1; i++) x;\n        a.length;\n        a[0];\n        try this.g() { x; } catch {}\n    }\n}\n",
            "redundant-statement",
            &[7, 8, 12, 16],
        ),
        // C3 goes by an identifier's name and its argument count: a reason, a custom error, a member call and Yul's `revert` do not count.
        (
            "EmptyRequire.sol",
            "pragma solidity 0.8.27;\nlibrary L {\n    function require(bool c) internal pure {}\n}\ncontract Q {\n    using L for bool;\n    error E();\n    function f(bool c) external pure {\n        c.require();\n        require(c);\n        require(c, \"reason\");\n        require(c, E());\n        if (c) revert();\n        if (c) revert(\"reason\");\n        if (c) revert E();\n        assembly { revert(0, 0) }\n    }\n}\n",
            "empty-require-revert",
            &[10, 13],
        ),
    ];
    check(&dir, cases);
}

/// The ports that walk C3's per-contract call graph (out-of-order-retryable,
/// state-change-without-event) build each deployable contract's graph once
/// per run, not once per function and contract. Sixty deployable contracts
/// sharing 300 entry points lint in about a second in a debug build; a
/// rebuild per pair took over a minute.
#[test]
fn call_graphs_are_built_once_per_run() {
    let dir = std::env::temp_dir().join(format!("c3-graphs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut source = String::from(
        "pragma solidity 0.8.19;\ninterface I { function createRetryableTicket() external; }\ncontract Base {\n    uint x;\n    I i;\n",
    );
    for f in 0..300 {
        source.push_str(&format!(
            "    function f{f}() external {{ x = {f}; i.createRetryableTicket(); g{f}(); }}\n    function g{f}() internal {{ x = {f}; }}\n"
        ));
    }
    source.push_str("}\n");
    for c in 0..60 {
        source.push_str(&format!("contract C{c} is Base {{}}\n"));
    }
    let file = dir.join("Many.sol");
    std::fs::write(&file, source).unwrap();
    let mut options = Options::new(dir.canonicalize().unwrap());
    options.severity = Some(vec![Severity::High, Severity::Med, Severity::Low, Severity::Info]);
    let start = std::time::Instant::now();
    let output = lint(std::slice::from_ref(&file), &options);
    let elapsed = start.elapsed();
    let root = dir.canonicalize().unwrap();
    let silent = instances(&output.json, &root, "state-change-without-event").len();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(output.error.is_none(), "{:?}", output.error);
    assert_eq!(silent, 300);
    assert!(elapsed.as_secs() < 20, "linting took {elapsed:?}");
}
