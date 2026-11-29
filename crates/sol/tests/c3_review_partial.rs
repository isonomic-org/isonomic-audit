// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Cases from review for the C3 ports of the detectors C2 covers in part
//! (`docs/sol-c3-gap.md`, PR 5), beyond C3's own tests in `c3_parity.rs`.
//! Each probes a place where a port could report more or less than C3;
//! the lines are read from C3's source.

mod c3_common;

use c3_common::{Case, check};

#[test]
fn review_cases() {
    let dir = std::env::temp_dir().join(format!("c3-review-partial-{}", std::process::id()));
    let cases: &[Case<'_>] = &[
        // Sends are `transfer`, `send` and `sendValue` on an address and `value` options on `call` or a `new`; any binary operation with an address operand anywhere the graph visits, a callee or modifier too, is a check; a call through `this` is not followed; the three modifier names exempt the function, whatever the modifier does (C3's own test of this imports the modifiers from a library that does not resolve here).
        (
            "EthSend.sol",
            "pragma solidity 0.8.19;\ncontract C { constructor() payable {} }\ninterface I { function foo() external payable; }\ncontract E {\n    address owner;\n    modifier onlyOwner() { _; }\n    modifier onlyRoleAdmin() { _; }\n    modifier requiresAuth() { _; }\n    modifier checks(address to) { require(to != owner); _; }\n    function plain(address to) external { payable(to).transfer(1); }\n    function checked(address to) external { require(to != address(0)); payable(to).transfer(1); }\n    function viaHelper(address to) external { check(to); payable(to).transfer(1); }\n    function viaModifier(address to) external checks(to) { payable(to).transfer(1); }\n    function check(address to) internal view { require(to == owner); }\n    function guarded(address to) external onlyOwner { payable(to).transfer(1); }\n    function role(address to) external onlyRoleAdmin { payable(to).transfer(1); }\n    function auth(address to) external requiresAuth { payable(to).transfer(1); }\n    function amount(address to, uint v) external { require(v > 0); (bool ok, ) = to.call{value: v}(\"\"); ok; }\n    function create() external { new C{value: 1}(); }\n    function member(I i) external { i.foo{value: 1}(); }\n    function viaThis(address to) external { this.ext(to); payable(to).transfer(1); }\n    function ext(address to) external view { require(to != owner); }\n    function sent(address to) external returns (bool) { return payable(to).send(1); }\n    function internalSend(address to) internal { payable(to).transfer(1); }\n}\n",
            "eth-send-unchecked-address",
            &[10, 18, 19, 21, 23],
        ),
        // Literals, `constant bool` names and their negations, in `||`, `&&` and `if` conditions; parentheses, an immutable, `==`, loop conditions, the conditional operator and assembly are not.
        (
            "MisusedBool.sol",
            "pragma solidity 0.8.19;\ncontract B {\n    bool constant T = true;\n    bool immutable I;\n    bool s;\n    constructor() { I = true; }\n    function f(bool x) external view returns (bool r) {\n        if (true) {}\n        if (!T) {}\n        if ((true)) {}\n        if (I) {}\n        r = x || T;\n        r = x && !false;\n        r = x == true;\n        while (true) { break; }\n        for (; false; ) {}\n        do {} while (false);\n        r = true ? x : s;\n        require(T || x);\n        if (x) {} else if (false) {}\n        assembly { if 1 {} }\n    }\n}\n",
            "misused-boolean",
            &[8, 9, 12, 13, 19, 20],
        ),
        // An encoded `block.timestamp` or `block.number` hashed directly or through a variable's initial value, a modulo whose left side is such a value, a variable initialized to one or a converted `blockhash`, and every `block.prevrandao`; parentheses, the right side, later assignments and state variables are not looked through.
        (
            "WeakRandom.sol",
            "pragma solidity 0.8.19;\ncontract W {\n    uint s;\n    function f(uint n) external view returns (uint r) {\n        r = uint(keccak256(abi.encodePacked(msg.sender, block.timestamp)));\n        r = uint(keccak256(abi.encodePacked((block.number))));\n        bytes memory b = abi.encode(block.number);\n        r = uint(keccak256(b));\n        b = abi.encode(n);\n        r = uint(keccak256(b));\n        r = block.timestamp % 10;\n        r = 10 % block.number;\n        uint t = block.timestamp;\n        r = t % 7;\n        r = (t) % 7;\n        r = uint256(blockhash(n)) % 3;\n        r = uint256(keccak256(abi.encodePacked(blockhash(n)))) % 3;\n        r = block.prevrandao;\n        r = s % 2;\n        bytes memory e = abi.encode(n);\n        e = abi.encode(block.timestamp);\n        r = uint(keccak256(e));\n    }\n}\n",
            "weak-randomness",
            &[5, 8, 10, 11, 14, 16, 18],
        ),
        // Paths as C3's control flow graph runs them: a later write, one in a branch or one before the call in a loop counts, and so does one after `revert()` or after a loop with no condition; a write in the calling statement, after `return` or after a `break` out of the loop does not; a `continue` goes back round; a `try` is one node; calls into the contract's own functions are not followed; `delegatecall` is no external call; a constructor is checked and an internal function is not.
        (
            "Reentrancy.sol",
            "pragma solidity 0.8.19;\ninterface I { function hello() external; function get() external returns (uint); }\ncontract R {\n    struct T { uint x; }\n    uint s;\n    T t;\n    I i;\n    constructor(I x) {\n        x.hello();\n        s = 1;\n    }\n    function later() external {\n        i.hello();\n        s = 1;\n    }\n    function same() external {\n        s = i.get();\n    }\n    function inCondition() external {\n        if (i.get() > 0) {\n            s = 1;\n        }\n    }\n    function returned(bool c) external {\n        if (c) {\n            i.hello();\n            return;\n        }\n        s = 1;\n    }\n    function afterRevert() external {\n        i.hello();\n        revert();\n        s = 1;\n    }\n    function loopBefore() external {\n        for (uint k; k < 3; k++) {\n            s = 1;\n            i.hello();\n        }\n    }\n    function broke(bool c) external {\n        while (c) {\n            s = 1;\n            i.hello();\n            break;\n        }\n    }\n    function continued(bool c) external {\n        for (uint k; k < 3; k++) {\n            s = 1;\n            if (c) {\n                i.hello();\n                continue;\n            }\n            return;\n        }\n    }\n    function tried() external {\n        try i.hello() {\n            s = 1;\n        } catch {}\n    }\n    function pointer() external {\n        T storage p = t;\n        i.hello();\n        p.x = 1;\n    }\n    function internalCallee() external {\n        i.hello();\n        set();\n    }\n    function delegated(address a) external {\n        (bool ok, ) = a.delegatecall(\"\");\n        s = ok ? 1 : 0;\n    }\n    function transferred(address a) external {\n        payable(a).transfer(1);\n        s = 1;\n    }\n    function forever() external {\n        for (;;) {\n            i.hello();\n        }\n        s = 1;\n    }\n    function set() internal { s = 2; }\n    function internalOne() internal {\n        i.hello();\n        s = 1;\n    }\n}\n",
            "reentrancy-state-change",
            &[9, 13, 20, 32, 39, 53, 66, 78, 83],
        ),
        // The compiler C3 reads gives an abstract contract's constructor `internal` visibility, so it is not checked; a deployable contract's is.
        (
            "ReentrancyAbstract.sol",
            "pragma solidity 0.8.19;\ninterface I { function hello() external; }\nabstract contract A {\n    uint s;\n    constructor(I x) {\n        x.hello();\n        s = 1;\n    }\n}\ncontract B is A {\n    constructor(I x) A(x) {\n        x.hello();\n        s = 2;\n    }\n}\n",
            "reentrancy-state-change",
            &[12],
        ),
        // Any named function that returns values, internal, external, library or attached, as a statement directly in a block; a getter, a function with no returns, parentheses, `unchecked`, an unbraced `if`, a used value, a builtin and call options are not.
        (
            "UncheckedReturn.sol",
            "pragma solidity 0.8.19;\nlibrary L { function twice(uint x) internal pure returns (uint) { return 2 * x; } }\ninterface T { function transfer(address, uint) external returns (bool); }\ncontract U {\n    using L for uint;\n    uint public v;\n    function get() public pure returns (uint) { return 1; }\n    function pay() external payable returns (uint) { return 1; }\n    function none() internal {}\n    function f(T t) external {\n        get();\n        this.get();\n        t.transfer(msg.sender, 1);\n        L.twice(1);\n        uint(3).twice();\n        this.v();\n        none();\n        (get());\n        unchecked { get(); }\n        if (v > 0) get();\n        uint x = get();\n        abi.encode(x);\n        this.pay{value: 0}();\n        if (v > 1) { get(); }\n    }\n}\n",
            "unchecked-return",
            &[11, 12, 13, 14, 15, 24],
        ),
        // The compiler resolves an overloaded name to the overload called, by a bare name or a member access.
        (
            "UncheckedOverloads.sol",
            "pragma solidity 0.8.19;\ninterface T {\n    function f(uint) external returns (bool);\n    function f(address) external;\n}\ncontract O {\n    function g(uint) internal pure returns (uint) { return 1; }\n    function g(address) internal pure {}\n    function h(T t) external {\n        t.f(1);\n        t.f(address(0));\n        g(1);\n        g(address(0));\n    }\n}\n",
            "unchecked-return",
            &[10, 12],
        ),
        // Mutable `address` and contract-typed state variables, as a mapping's value or key too, named anywhere on the left, set from a parameter named anywhere on the right that no `==` or `!=` in the function names; in any function. `address payable`, immutables and a mapping from addresses to numbers are not tracked.
        (
            "ZeroCheck.sol",
            "pragma solidity 0.8.19;\ninterface IT {}\ncontract Z {\n    address a;\n    address payable p;\n    IT t;\n    mapping(uint => IT) byId;\n    mapping(IT => uint) byToken;\n    mapping(address => uint) bal;\n    address immutable im;\n    constructor(address x) {\n        im = x;\n        a = x;\n    }\n    function setPayable(address x) external { p = payable(x); }\n    function setToken(address x) external { t = IT(x); }\n    function setById(address x) external { byId[1] = IT(x); }\n    function setByToken(IT k, uint v) external { byToken[k] = v; }\n    function setBal(address x) external { bal[x] = 1; }\n    function indexByState(uint v) external { bal[a] = v; }\n    function late(address x) external { a = x; require(x != address(0)); }\n    function ordered(address x) external { require(uint160(x) > 0); a = x; }\n    function sender() external { a = msg.sender; }\n    function local(address x) external { address l = x; a = l; }\n    function internalSet(address x) internal { a = x; }\n}\n",
            "state-no-address-check",
            &[13, 16, 17, 18, 20, 22, 25],
        ),
        // A local declared without a value and never on the left of an assignment, whether read or not; `++` and `delete` do not assign, an index on the left does, a tuple does, and a Yul assignment to the same name anywhere in the project does; struct types are left out.
        (
            "Uninitialized.sol",
            "pragma solidity 0.8.19;\ncontract V {\n    struct S { uint a; }\n    function f(uint[] memory xs) external pure returns (uint) {\n        uint a;\n        uint b;\n        b = 1;\n        uint c;\n        c++;\n        uint i;\n        xs[i] = 2;\n        S memory s;\n        S[] memory ss;\n        uint y;\n        assembly { y := 1 }\n        uint q;\n        uint w;\n        (w, ) = (1, 2);\n        uint m;\n        delete m;\n        for (uint k; k < 2; k++) {}\n        return a + b + c + y + q + w + s.a + ss.length;\n    }\n    function g() external pure {\n        assembly {\n            let q := 0\n            q := 1\n        }\n    }\n}\n",
            "uninitialized-local-variable",
            &[5, 8, 19, 21],
        ),
        // Public functions no bare name refers to, in a library too; a call through `this`, `super` or the contract's name does not count, a use as a value does; virtual, override, abstract and external functions are not checked.
        (
            "Unused.sol",
            "pragma solidity 0.8.19;\nlibrary L { function lib() public pure returns (uint) { return 1; } }\nabstract contract A { function inAbstract() public {} }\ncontract P {\n    function used() public {}\n    function viaThis() public {}\n    function asValue() public {}\n    function virt() public virtual {}\n    function unusedPub() public {}\n    function viaSuper() public virtual {}\n    function ext() external {\n        used();\n        this.viaThis();\n        function() fp = asValue;\n        fp();\n    }\n}\ncontract Q is P {\n    function virt() public override {}\n    function viaSuper() public override { super.viaSuper(); }\n    function viaName() public { P.used(); }\n}\n",
            "unused-public-function",
            &[2, 6, 9, 21],
        ),
        // A number as written ending in `0000` once `_` is dropped, with its unit and as an array length too; hex, `e` and Yul literals are not.
        (
            "Literals.sol",
            "pragma solidity 0.8.19;\ncontract N {\n    uint a = 10000;\n    uint b = 1_0000;\n    uint c = 1000;\n    uint d = 0x10000;\n    uint e = 10000e1;\n    uint f = 10000 ether;\n    uint[10000] g;\n    uint h = 1.0000 * 1;\n    function y() external pure returns (uint r) { assembly { r := 10000 } }\n}\n",
            "large-numeric-literal",
            &[3, 4, 8, 9, 10],
        ),
        // A pragma that allows only releases after 0.20 still gets Yul in its AST.
        (
            "YulReturnLater.sol",
            "pragma solidity >0.20.99;\ncontract Y {\n    function f() external pure {\n        assembly { return(0, 0) }\n    }\n}\n",
            "yul-return",
            &[4],
        ),
        // A 1.x pragma too.
        (
            "YulReturnOne.sol",
            "pragma solidity ^1.0.0;\ncontract Y {\n    function f() external pure {\n        assembly { return(0, 0) }\n    }\n}\n",
            "yul-return",
            &[4],
        ),
        // A call the start of the body does not reach is no call site: after an `if` whose branches both return, or after a `break` or `continue` in a loop, even with a write after it.
        (
            "ReentrancyUnreached.sol",
            "pragma solidity 0.8.19;\ninterface I { function hello() external; }\ncontract R {\n    uint s;\n    I i;\n    function f(bool c) external { if (c) { return; } else { return; } i.hello(); s = 1; }\n    function g() external { for (uint k; k < 2; k++) { break; i.hello(); } s = 1; }\n    function h() external { for (uint k; k < 2; k++) { continue; i.hello(); } s = 1; }\n    function live() external { i.hello(); s = 1; }\n}\n",
            "reentrancy-state-change",
            &[9],
        ),
        // In a file only compilers before 0.6 build, which export assembly as a string, C3 sees no Yul assignment, so a local assigned only in assembly is reported.
        (
            "UninitializedOld.sol",
            "pragma solidity ^0.5.0;\ncontract U {\n    function f() external pure returns (uint) {\n        uint r;\n        assembly { r := 1 }\n        return r;\n    }\n}\n",
            "uninitialized-local-variable",
            &[4],
        ),
        // A pragma that also allows 0.6 or later keeps the Yul assignment, as yul-return reads it.
        (
            "UninitializedMixed.sol",
            "pragma solidity >=0.5.0 <0.7.0;\ncontract U {\n    function f() external pure returns (uint) {\n        uint r;\n        assembly { r := 1 }\n        return r;\n    }\n}\n",
            "uninitialized-local-variable",
            &[],
        ),
    ];
    check(&dir, cases);
}
