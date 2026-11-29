// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Cases from review for the C3 ports (`docs/sol-c3-gap.md`), beyond C3's
//! own tests in `c3_parity.rs`: small contracts linted as a scan lints
//! them, with the lines where C3 reports (or does not) and the port must
//! agree.

mod c3_common;

use c3_common::instances;
use isonomic_audit_sol::host::config::lint::Severity;
use isonomic_audit_sol::run::{Options, lint, lint_syntax};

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
            "SendShapes.sol",
            "pragma solidity 0.8.19;\ncontract S {\n    function f(address payable a, bool c) external {\n        a.send(1);\n        unchecked { a.send(1); }\n        if (c) a.send(1);\n        if (c) { a.send(1); }\n        for (uint i; i < 1; i++) a.send(1);\n        while (c) a.send(1);\n        do a.send(1); while (c);\n        { a.send(1); }\n        (a.send(1));\n        payable(msg.sender).send(1);\n        bool ok = a.send(1);\n        require(a.send(1));\n        try this.g() { a.send(1); } catch { a.send(1); }\n    }\n    function g() external {}\n}\n",
            "unchecked-send",
            &[4, 7, 11, 13, 16, 16],
        ),
        (
            "SendLibrary.sol",
            "pragma solidity 0.8.19;\nlibrary L {\n    function send(uint x, uint y) internal pure returns (uint) { return x + y; }\n}\ncontract S {\n    using L for uint;\n    function f(uint x, address payable a) external {\n        x.send(1);\n        a.send(1);\n    }\n}\n",
            "unchecked-send",
            &[9],
        ),
        (
            "Erc20Bases.sol",
            "pragma solidity 0.8.19;\ninterface IERC20 {\n    function transferFrom(address, address, uint) external returns (bool);\n    function approve(address, uint) external returns (bool);\n}\ninterface IERC721 {\n    function transferFrom(address, address, uint) external;\n}\ncontract T {\n    struct Cfg { IERC20 tok; }\n    IERC20 token;\n    IERC721 nft;\n    IERC20[] tokens;\n    Cfg cfg;\n    function f(address a) external {\n        token.transferFrom(a, a, 1);\n        nft.transferFrom(a, a, 1);\n        IERC20(a).transferFrom(a, a, 1);\n        IERC721(a).transferFrom(a, a, 1);\n        tokens[0].transferFrom(a, a, 1);\n        cfg.tok.transferFrom(a, a, 1);\n        get().transferFrom(a, a, 1);\n        payable(a).transfer(1);\n        bytes4 s = IERC20.approve.selector;\n        bytes4 t = IERC20.transferFrom.selector;\n    }\n    function g(IERC721 token) external {\n        token.transferFrom(msg.sender, msg.sender, 1);\n    }\n    function get() internal view returns (IERC20) { return token; }\n}\n",
            "unsafe-erc20-operation",
            &[16, 18, 20, 21, 22, 23, 24, 25],
        ),
        (
            "Deadlines.sol",
            "pragma solidity 0.8.19;\ninterface R {\n    function swapExactTokensForTokens(uint amountIn, uint amountOutMin, address[] calldata path, address to, uint deadline) external returns (uint[] memory);\n    function swapExactETHForTokens(uint amountOutMin, address[] calldata path, address to, uint deadline) external payable returns (uint[] memory);\n}\nstruct ExactInputParams { bytes path; address recipient; uint256 deadline; uint256 amountIn; uint256 amountOutMinimum; }\nlibrary V3 {\n    struct ExactInputParams { bytes path; address recipient; uint256 deadline; uint256 amountIn; uint256 amountOutMinimum; }\n}\ncontract C {\n    function f(R r, address[] calldata p) external payable {\n        r.swapExactTokensForTokens(1, 1, p, msg.sender, block.timestamp);\n        r.swapExactTokensForTokens(1, 1, p, msg.sender, (block.timestamp));\n        r.swapExactTokensForTokens(1, 1, p, msg.sender, block.timestamp + 1);\n        r.swapExactETHForTokens{value: 1}(1, p, msg.sender, block.timestamp);\n        r.swapExactTokensForTokens({amountIn: 1, amountOutMin: 1, path: p, to: msg.sender, deadline: block.timestamp});\n        r.swapExactTokensForTokens({deadline: block.timestamp, amountIn: 1, amountOutMin: 1, path: p, to: msg.sender});\n        ExactInputParams memory e = ExactInputParams(\"\", msg.sender, block.timestamp, 1, 1);\n        V3.ExactInputParams memory g = V3.ExactInputParams(\"\", msg.sender, block.timestamp, 1, 1);\n        e = ExactInputParams({path: \"\", recipient: msg.sender, deadline: block.timestamp, amountIn: 1, amountOutMinimum: 1});\n    }\n}\n",
            "block-timestamp-deadline",
            &[12, 16, 18, 20],
        ),
        (
            "Tickets.sol",
            "pragma solidity 0.8.19;\ninterface I {\n    function createRetryableTicket() external payable returns (uint);\n    function unsafeCreateRetryableTicket() external payable returns (uint);\n}\nabstract contract A {\n    I i;\n    function twice() external { i.createRetryableTicket(); i.createRetryableTicket(); }\n}\nlibrary L {\n    function t(I i) internal { i.createRetryableTicket(); }\n}\ncontract B {\n    I i;\n    function viaThis() external { i.createRetryableTicket(); this.one(); }\n    function one() public { i.createRetryableTicket(); }\n    function viaInternal() external { i.createRetryableTicket(); one(); }\n    function withOptions() external payable { i.createRetryableTicket{value: 1}(); i.createRetryableTicket{value: 1}(); }\n    function viaModifier() external m { i.createRetryableTicket(); }\n    modifier m() { i.unsafeCreateRetryableTicket(); _; }\n    function viaLibrary() external { i.createRetryableTicket(); L.t(i); }\n    function rec(uint n) public { i.createRetryableTicket(); if (n > 0) rec(n - 1); }\n}\n",
            "out-of-order-retryable",
            &[17, 19, 21, 22],
        ),
        // The graph is the deployable contract's: `hook()` reaches Child's override, `super.h()` the base's.
        (
            "TicketsVirtual.sol",
            "pragma solidity 0.8.19;\ninterface I {\n    function createRetryableTicket() external payable returns (uint);\n}\ncontract Base {\n    I i;\n    function go() external { i.createRetryableTicket(); hook(); }\n    function hook() internal virtual {}\n}\ncontract Child is Base {\n    function hook() internal override { i.createRetryableTicket(); }\n}\ncontract P {\n    I j;\n    function h() internal virtual { j.createRetryableTicket(); }\n}\ncontract Q is P {\n    function h() internal override { super.h(); }\n    function run() external { j.createRetryableTicket(); h(); }\n}\n",
            "out-of-order-retryable",
            &[7, 19],
        ),
        // An index has the mapping's value type, not its key's.
        (
            "Erc20MappingKey.sol",
            "pragma solidity 0.8.19;\ninterface IERC20 {\n    function transferFrom(address, address, uint) external returns (bool);\n}\ninterface IToken {\n    function transferFrom(address, address, uint) external returns (bool);\n}\ncontract M {\n    mapping(IERC20 => IToken) m;\n    mapping(IToken => IERC20) n;\n    function f(IERC20 e, IToken t) external {\n        m[e].transferFrom(msg.sender, msg.sender, 1);\n        n[t].transferFrom(msg.sender, msg.sender, 1);\n    }\n}\n",
            "unsafe-erc20-operation",
            &[13],
        ),
        // A name takes the declaration in scope at the use.
        (
            "Erc20Scopes.sol",
            "pragma solidity 0.8.19;\ninterface IERC20 {\n    function transferFrom(address, address, uint) external returns (bool);\n}\ninterface IToken {\n    function transferFrom(address, address, uint) external returns (bool);\n}\ncontract S {\n    IERC20 x;\n    function f(IToken tok, IERC20 erc) external {\n        { IToken x = tok; x.transferFrom(msg.sender, msg.sender, 1); }\n        { IERC20 x = erc; x.transferFrom(msg.sender, msg.sender, 1); }\n        x.transferFrom(msg.sender, msg.sender, 1);\n        for (IToken x = tok; false;) { x.transferFrom(msg.sender, msg.sender, 1); }\n    }\n}\n",
            "unsafe-erc20-operation",
            &[12, 13],
        ),
        (
            "Erc20Alias.sol",
            "pragma solidity 0.8.19;\nimport {IERC20 as Token} from \"./Missing.sol\";\ncontract A {\n    Token t;\n    function f() external {\n        t.transferFrom(msg.sender, msg.sender, 1);\n        Token(msg.sender).transferFrom(msg.sender, msg.sender, 1);\n    }\n}\n",
            "unsafe-erc20-operation",
            &[6, 7],
        ),
        // The overload the call selects is the one followed.
        (
            "TicketsOverload.sol",
            "pragma solidity 0.8.19;\ninterface I {\n    function createRetryableTicket() external payable returns (uint);\n}\ncontract O {\n    I i;\n    function go() external { i.createRetryableTicket(); f(1); }\n    function go2() external { i.createRetryableTicket(); f(address(0)); }\n    function f(uint) internal { i.createRetryableTicket(); }\n    function f(address) internal {}\n}\n",
            "out-of-order-retryable",
            &[7],
        ),
        // A modifier resolves to the deployable contract's override.
        (
            "TicketsModifier.sol",
            "pragma solidity 0.8.19;\ninterface I {\n    function createRetryableTicket() external payable returns (uint);\n}\ncontract MB {\n    I i;\n    modifier m() virtual { _; }\n    function go() external m { i.createRetryableTicket(); }\n}\ncontract MC is MB {\n    modifier m() override { i.createRetryableTicket(); _; }\n}\n",
            "out-of-order-retryable",
            &[8],
        ),
        // An override or a public variable's getter takes the selector, so the base's function is no entry point and is in no graph.
        (
            "TicketsSelector.sol",
            "pragma solidity 0.8.19;\ninterface I {\n    function createRetryableTicket() external payable returns (uint);\n}\nabstract contract B {\n    I i;\n    function go() external virtual { i.createRetryableTicket(); i.createRetryableTicket(); }\n    function x() external virtual returns (uint) { i.createRetryableTicket(); i.createRetryableTicket(); return 1; }\n}\ncontract C is B {\n    uint public override x;\n    function go() external override {}\n}\n",
            "out-of-order-retryable",
            &[],
        ),
        // `A1.h()` starts the lookup at A1, a bare `h()` at the deployable contract.
        (
            "TicketsExplicit.sol",
            "pragma solidity 0.8.19;\ninterface I {\n    function createRetryableTicket() external payable returns (uint);\n}\ncontract A1 {\n    I i;\n    function h() internal virtual { i.createRetryableTicket(); }\n}\ncontract B1 is A1 {\n    function h() internal override {}\n    function go() external { i.createRetryableTicket(); A1.h(); }\n    function go2() external { i.createRetryableTicket(); h(); }\n}\n",
            "out-of-order-retryable",
            &[11],
        ),
        // A call in a free function is looked up from the deployable contract, so `help` there is the contract's function of that name and parameters.
        (
            "TicketsFree.sol",
            "pragma solidity 0.8.19;\ninterface I {\n    function createRetryableTicket() external payable returns (uint);\n}\nfunction help(I i) {}\nfunction outer(I i) { help(i); }\ncontract F {\n    I i;\n    function help(I j) internal { j.createRetryableTicket(); }\n    function go() external { i.createRetryableTicket(); outer(i); }\n}\n",
            "out-of-order-retryable",
            &[10],
        ),
        (
            "TicketsRecursive.sol",
            "pragma solidity 0.8.19;\ninterface I {\n    function createRetryableTicket() external payable returns (uint);\n}\ncontract B {\n    I i;\n    function rec(uint n) public { i.createRetryableTicket(); if (n > 0) rec(n - 1); }\n}\n",
            "out-of-order-retryable",
            &[7],
        ),
        (
            "Destruct.sol",
            "pragma solidity 0.8.19;\ncontract D {\n    function a(address payable to) external { selfdestruct(to); }\n    function b(address payable to) external { assembly { selfdestruct(to) } }\n}\n",
            "selfdestruct",
            &[3],
        ),
        (
            "Roles.sol",
            "pragma solidity 0.8.19;\ncontract Ownable { modifier onlyOwner() { _; } }\ncontract AccessControl {\n    modifier onlyRole(bytes32 r) { _; }\n    modifier onlyRoleOrAdmin() { _; }\n}\ncontract Auth2 {}\ncontract X is Ownable, AccessControl, Auth2 {\n    constructor() Ownable() {}\n    function a() external onlyOwner {}\n    function b() external onlyRole(0) {}\n    function c() external onlyRoleOrAdmin {}\n    function d() external {}\n}\n",
            "centralization-risk",
            &[8, 8, 10, 11, 12],
        ),
        (
            "QualifiedBase.sol",
            "pragma solidity 0.8.19;\nimport \"./Missing.sol\" as N;\ncontract Z is N.Ownable {\n    function a() external N.onlyRole(0) {}\n}\n",
            "centralization-risk",
            &[4],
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
