// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Cases from review for the two C3 ports that go by their own IDs, since
//! C3's are also C2's (`docs/sol-c3-gap.md`, PR 5): C3's `costly-loop` as
//! `loop-reaches-storage-write` and its `empty-block` as
//! `empty-block-in-function`. Each probes a place where a port could report
//! more or less than C3; the lines are read from C3's source.

mod c3_common;

use c3_common::{Case, check};

#[test]
fn review_cases() {
    let dir = std::env::temp_dir().join(format!("c3-review-renamed-{}", std::process::id()));
    let cases: &[Case<'_>] = &[
        // A loop that writes state itself, in its initializer or update, through a storage pointer, or in what its calls reach through the contract's graph, a modifier's loop too, with a call resolved for each deployable contract (`hook` writes only as `Child` overrides it); a call through `this`, a Yul loop, and loops in a constructor, in an internal function nothing calls or in an abstract contract nothing deploys are not.
        (
            "LoopWrites.sol",
            "pragma solidity 0.8.19;\ncontract Base {\n    uint s;\n    uint[] arr;\n    constructor() { for (uint i; i < 2; i++) { s = i; } }\n    modifier m() { for (uint i; i < 2; i++) { s = i; } _; }\n    function usesM() external m {}\n    function write() internal { s = 1; }\n    function mid() internal { write(); }\n    function one() internal pure returns (uint) { return 1; }\n    function hook() internal virtual {}\n    function viaHelper() external { for (uint i; i < 2; i++) { write(); } }\n    function deep() external { while (s < 0) { mid(); } }\n    function local() external pure returns (uint t) { for (uint i; i < 2; i++) { t += one(); } }\n    function initWrites() external { for (s = 0; s < 2; ) { break; } }\n    function updateWrites() external { for (uint i; i < 2; s++) { i++; } }\n    function doLoop() external { do { s++; } while (s < 2); }\n    function pointer() external { uint[] storage p = arr; for (uint i; i < 2; i++) { p.push(i); } }\n    function viaThis() external { for (uint i; i < 2; i++) { this.ext(); } }\n    function ext() external { s = 2; }\n    function viaHook() external { for (uint i; i < 2; i++) { hook(); } }\n    function nested() external {\n        for (uint i; i < 2; i++) {\n            for (uint j; j < 2; j++) { s = j; }\n        }\n    }\n    function yul() external { assembly { for { let i := 0 } lt(i, 2) { i := add(i, 1) } { sstore(0, i) } } }\n    function unreached() internal { for (uint i; i < 2; i++) { s = i; } }\n}\ncontract Child is Base {\n    function hook() internal override { s = 3; }\n}\nabstract contract Abs {\n    uint z;\n    function f() external { for (uint i; i < 2; i++) { z = i; } }\n}\n",
            "loop-reaches-storage-write",
            &[6, 12, 13, 15, 16, 17, 18, 21, 23, 24],
        ),
        // Any empty block in a function, its whole body or a nested one, free, in a library, `virtual` or with a modifier, once per function; in a constructor, `receive` or `fallback` only a nested one, reported where it is; a modifier's blocks, an empty `unchecked` block and inline assembly are not.
        (
            "EmptyBlocks.sol",
            "pragma solidity 0.8.19;\ninterface I { function f() external; }\nfunction freeFn() pure {}\nlibrary L { function l() internal pure {} }\ncontract E {\n    modifier m() { {} _; }\n    constructor() {\n        {}\n    }\n    receive() external payable {}\n    fallback() external payable { if (msg.value > 0) {} }\n    function a() external {}\n    function b() external virtual {}\n    function c(uint x) external pure {\n        if (x > 0) {} else {}\n        {}\n    }\n    function d() external pure { unchecked {} }\n    function e() external pure { unchecked { {} } }\n    function g() external pure { assembly {} }\n    function t(I i) external { try i.f() { i.f(); } catch {} }\n    function k() external payable m {}\n    function h() external pure { uint x = 1; x; }\n}\ncontract F {\n    constructor() {}\n}\n",
            "empty-block-in-function",
            &[3, 4, 8, 11, 12, 13, 14, 19, 21, 22],
        ),
    ];
    check(&dir, cases);
}
